/* SPDX-License-Identifier: MIT */
/* sshd.c - ssh server.
 *
 * It serves commands, shells, forwarding and SFTP over the SSH protocol, by
 * way of the vendored libssh, and only to those who log in. There is no other
 * protocol. It listens on 127.0.0.1 unless told otherwise.
 */
#include <config.h>
#if defined (HAVE_UNISTD_H)
# include <unistd.h>
#endif

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <netdb.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/xattr.h>
#include <endian.h>
#include <signal.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <fnmatch.h>
#include <glob.h>
#include <time.h>
#include <poll.h>
#include <limits.h>
#include <arpa/inet.h>
#include <grp.h>

#include <sys/resource.h>
#include <sys/syscall.h>

#include "loadables.h"
#include "bashcred_privdrop.h"
#include "auth-v2-client.h"
#include "authority-route.h"
#include "sftp-server.h"

#if defined (__has_include)
# if __has_include ("_libssh_libssh.h")
#  include "_libssh_libssh.h"
#  include "_libssh_server.h"
#  include "_libssh_callbacks.h"
#  define BSSHD_HAVE_LIBSSH_SERVER 1
# elif __has_include ("_libssh/libssh.h")
#  include "_libssh/libssh.h"
#  include "_libssh/server.h"
#  include "_libssh/callbacks.h"
#  define BSSHD_HAVE_LIBSSH_SERVER 1
# endif
#endif
#ifndef BSSHD_HAVE_LIBSSH_SERVER
# define BSSHD_HAVE_LIBSSH_SERVER 0
#endif

#if BSSHD_HAVE_LIBSSH_SERVER
static int bsshd_libssh_initialized;
static int
bsshd_libssh_ensure_initialized (void)
{
  if (bsshd_libssh_initialized)
    return 0;
  if (ssh_init () != SSH_OK)
    return -1;
  bsshd_libssh_initialized = 1;
  return 0;
}
extern int bashos_channel_is_eow (ssh_channel);
extern int bashos_channel_is_closing (ssh_channel);
extern int bashos_channel_send_eow (ssh_channel);
#endif

typedef struct {
  char *p;
  size_t n, cap;
} blob;

typedef struct {
  int enabled;
  bc_user_info user;
  gid_t groups[BC_PD_GROUPS_MAX + 1];
  int ngroups;
} bsshd_target_user;

/* What the options before a key in authorized_keys say. */
typedef struct {
  int forced;                   /* the key has a command, which may be empty */
  char forced_command[8192];
  int no_pty;
  int no_agent_forwarding;
  int no_port_forwarding;
  time_t expiry;                /* the earliest, 0 without */
  /* Lists of strings with a NUL behind each, and one more at the end. */
  char open[8192], listen[8192], env[8192];
} bsshd_authz_options;

static void
bsshd_authz_options_clear (bsshd_authz_options *opts)
{
  if (opts)
    memset (opts, 0, sizeof *opts);
}

static int
bsshd_apply_target_current_process (const bsshd_target_user *target,
                                    char *errbuf, size_t errsz)
{
  if (!target || !target->enabled)
    return 0;

  if (setenv ("USER", target->user.name, 1) < 0 ||
      setenv ("LOGNAME", target->user.name, 1) < 0 ||
      setenv ("HOME", target->user.home[0] ? target->user.home : "/", 1) < 0 ||
      setenv ("SHELL", target->user.shell[0] ? target->user.shell : "/bin/bash", 1) < 0)
    {
      snprintf (errbuf, errsz, "target env: %s", strerror (errno));
      return -1;
    }

  if (target->user.home[0] && chdir (target->user.home) < 0)
    {
      snprintf (errbuf, errsz, "chdir %s: %s",
                target->user.home, strerror (errno));
      return -1;
    }

  if (geteuid () == 0)
    {
      char drop_err[BC_PD_ERR_MAX];
      if (bc_privdrop_to_user (target->user.uid, target->user.gid,
                               target->groups, target->ngroups,
                               drop_err, sizeof drop_err) < 0)
        {
          snprintf (errbuf, errsz, "privdrop %s: %s",
                    target->user.name, drop_err);
          return -1;
        }
    }
  else if (geteuid () != target->user.uid || getegid () != target->user.gid)
    {
      snprintf (errbuf, errsz, "cannot switch to %s without root",
                target->user.name);
      return -1;
    }

  return 0;
}

#define BSSHD_AUTH_PUBLICKEY 0x01
#define BSSHD_AUTH_PASSWORD  0x02

#define BSSHD_AUTH_DEV "/dev/bashos-auth"
#define BSSHD_AUTH_IOC_MAGIC 0xBA
#define BSSHD_AUTH_MAX_SECRET 4096
#define BSSHD_AUTH_TOKEN_BYTES 32
#define BSSHD_AUTH_USER_BYTES 64

struct bsshd_auth_handle {
  unsigned int id;
  unsigned int flags;
};

struct bsshd_auth_secret_write {
  unsigned int id;
  unsigned int len;
  unsigned long long user_ptr;
};

#define BSSHD_AUTH_IOC_NEW_SECRET \
  _IOWR(BSSHD_AUTH_IOC_MAGIC, 0x02, struct bsshd_auth_handle)
#define BSSHD_AUTH_IOC_WRITE_SECRET \
  _IOW(BSSHD_AUTH_IOC_MAGIC, 0x03, struct bsshd_auth_secret_write)
#define BSSHD_AUTH_IOC_SEAL_SECRET \
  _IOW(BSSHD_AUTH_IOC_MAGIC, 0x04, struct bsshd_auth_handle)
#define BSSHD_AUTH_IOC_CLEAR_SECRET \
  _IOW(BSSHD_AUTH_IOC_MAGIC, 0x05, struct bsshd_auth_handle)

static volatile sig_atomic_t stop_server;
static volatile sig_atomic_t reload_server;

/* Per-IP failed-handshake accounting for the `run` accept loop
 * (sshd-per-ip-auth-ratelimit, v4.3 SSH server hardening).
 *
 * Each entry tracks one peer IP's failed-handshake count over a
 * sliding window. When the count reaches --auth-fail-max within
 * --auth-fail-window-sec, the peer enters a cooldown of
 * --auth-fail-cooldown-sec during which new connections from that
 * IP are accepted+closed before the SSH handshake. A login takes
 * back what was counted for the same account, not for others. Of an
 * IPv6 address the network (/64) counts, as a client has all of it.
 * The table is bounded; when full, the least-recently-active entry
 * is evicted FIFO-style.
 *
 * Defaults: --auth-fail-max=0 means disabled (back-compat — existing
 * `sshd run` invocations are unaffected unless they opt in).
 * Capture is loopback-by-default (per the file docstring) so "per-IP"
 * is mostly per-source-IP for whichever loopback / LAN clients reach
 * the listener. */
#define BSSHD_FAIL_TBL_MAX 1024
static struct {
  char ip[48];          /* INET6_ADDRSTRLEN=46 + slack */
  int fails;            /* of all accounts together */
  struct { uint64_t account; int fails; } by[8];  /* those a login can take back */
  time_t window_start;  /* timestamp of first fail in the current window */
  time_t last_fail;     /* timestamp of most recent fail (for cooldown) */
  int blocked_logged;   /* one-shot diag flag to avoid spam */
} bsshd_fail_tbl[BSSHD_FAIL_TBL_MAX];
static size_t bsshd_fail_n;

/* An IPv4 client of a server that listens on :: has an address like
   ::ffff:192.0.2.1. Everything here is told the IPv4 address. */
static int
bsshd_mapped_address (const struct sockaddr_storage *sa, struct in_addr *v4)
{
  const struct sockaddr_in6 *a = (const struct sockaddr_in6 *) sa;
  if (sa->ss_family != AF_INET6 || !IN6_IS_ADDR_V4MAPPED (&a->sin6_addr))
    return 0;
  memcpy (v4, a->sin6_addr.s6_addr + 12, sizeof *v4);
  return 1;
}

static int bsshd_peer_to_str (const struct sockaddr_storage *sa,
                              char *out, size_t outsz)
{
  struct in_addr v4;
  if (bsshd_mapped_address (sa, &v4))
    return inet_ntop (AF_INET, &v4, out, outsz) ? 0 : -1;
  if (sa->ss_family == AF_INET) {
    const struct sockaddr_in *a = (const struct sockaddr_in *) sa;
    return inet_ntop (AF_INET, &a->sin_addr, out, outsz) ? 0 : -1;
  }
  if (sa->ss_family == AF_INET6) {
    const struct sockaddr_in6 *a = (const struct sockaddr_in6 *) sa;
    return inet_ntop (AF_INET6, &a->sin6_addr, out, outsz) ? 0 : -1;
  }
  return -1;
}

/* The name under which a client is counted. */
static void
bsshd_peer_key (const struct sockaddr_storage *sa, char *out, size_t size)
{
  const struct sockaddr_in6 *a = (const struct sockaddr_in6 *) sa;
  struct in_addr v4;
  *out = '\0';
  /* The addresses of one link share a network without being one client. */
  if (sa->ss_family != AF_INET6 || bsshd_mapped_address (sa, &v4)
      || IN6_IS_ADDR_LINKLOCAL (&a->sin6_addr)
      || IN6_IS_ADDR_LOOPBACK (&a->sin6_addr))
    {
      if (bsshd_peer_to_str (sa, out, size) < 0)
        *out = '\0';
      return;
    }
  struct in6_addr net = a->sin6_addr;
  memset (net.s6_addr + 8, 0, 8);
  if (inet_ntop (AF_INET6, &net, out, size) && strlen (out) + 4 < size)
    strcat (out, "/64");
}

static int bsshd_peer_slot (const char *ip)
{
  for (size_t i = 0; i < bsshd_fail_n; i++)
    if (strcmp (bsshd_fail_tbl[i].ip, ip) == 0)
      return (int) i;
  if (bsshd_fail_n < BSSHD_FAIL_TBL_MAX) {
    int s = (int) bsshd_fail_n++;
    memset (&bsshd_fail_tbl[s], 0, sizeof bsshd_fail_tbl[s]);
    strncpy (bsshd_fail_tbl[s].ip, ip, sizeof bsshd_fail_tbl[s].ip - 1);
    return s;
  }
  /* Evict the entry with the oldest last_fail (FIFO-by-activity). */
  int oldest = 0;
  for (size_t i = 1; i < bsshd_fail_n; i++)
    if (bsshd_fail_tbl[i].last_fail < bsshd_fail_tbl[oldest].last_fail)
      oldest = (int) i;
  memset (&bsshd_fail_tbl[oldest], 0, sizeof bsshd_fail_tbl[oldest]);
  strncpy (bsshd_fail_tbl[oldest].ip, ip, sizeof bsshd_fail_tbl[oldest].ip - 1);
  return oldest;
}

static void
bsshd_peer_forget (int slot)
{
  bsshd_fail_tbl[slot].fails = 0;
  memset (bsshd_fail_tbl[slot].by, 0, sizeof bsshd_fail_tbl[slot].by);
  bsshd_fail_tbl[slot].window_start = 0;
  bsshd_fail_tbl[slot].last_fail = 0;
  bsshd_fail_tbl[slot].blocked_logged = 0;
}

static int bsshd_peer_blocked (int slot, long fail_max, long window_s,
                               long cooldown_s, time_t now)
{
  if (fail_max <= 0) return 0;  /* disabled */
  if (bsshd_fail_tbl[slot].fails < fail_max) return 0;
  /* Cooldown elapsed since last fail — reset/allow path. */
  if (cooldown_s > 0 && now - bsshd_fail_tbl[slot].last_fail >= cooldown_s) {
    bsshd_peer_forget (slot);
    return 0;
  }
  /* Stale window without enough new fails — also reset. */
  if (window_s > 0 && now - bsshd_fail_tbl[slot].window_start > window_s
      && bsshd_fail_tbl[slot].fails < fail_max) {
    bsshd_peer_forget (slot);
    return 0;
  }
  (void) window_s;
  return 1;
}

static void bsshd_peer_record_fail (int slot, uint64_t account, long window_s, time_t now)
{
  /* Roll the window forward if the previous window has elapsed. */
  if (window_s > 0
      && bsshd_fail_tbl[slot].fails > 0
      && now - bsshd_fail_tbl[slot].window_start > window_s) {
    bsshd_peer_forget (slot);
  }
  if (bsshd_fail_tbl[slot].fails == 0)
    bsshd_fail_tbl[slot].window_start = now;
  bsshd_fail_tbl[slot].fails++;
  bsshd_fail_tbl[slot].last_fail = now;
  int n = (int) (sizeof bsshd_fail_tbl[slot].by / sizeof *bsshd_fail_tbl[slot].by), i = 0;
  while (i < n && bsshd_fail_tbl[slot].by[i].fails
         && bsshd_fail_tbl[slot].by[i].account != account)
    i++;
  if (i < n)
    {
      bsshd_fail_tbl[slot].by[i].account = account;
      bsshd_fail_tbl[slot].by[i].fails++;
    }
}

/* ACCOUNT has logged in: what was refused to it before was no guessing. */
static void
bsshd_peer_clear (int slot, uint64_t account)
{
  int n = (int) (sizeof bsshd_fail_tbl[slot].by / sizeof *bsshd_fail_tbl[slot].by);
  for (int i = 0; i < n; i++)
    if (bsshd_fail_tbl[slot].by[i].fails && bsshd_fail_tbl[slot].by[i].account == account)
      {
        bsshd_fail_tbl[slot].fails -= bsshd_fail_tbl[slot].by[i].fails;
        /* The entries in use stand together at the front. */
        while (n > i + 1 && !bsshd_fail_tbl[slot].by[n - 1].fails) n--;
        bsshd_fail_tbl[slot].by[i] = bsshd_fail_tbl[slot].by[n - 1];
        bsshd_fail_tbl[slot].by[n - 1].fails = 0;
        break;
      }
  if (bsshd_fail_tbl[slot].fails <= 0)
    bsshd_peer_forget (slot);
}

struct bsshd_child_guard {
  struct sigaction old_action;
  sigset_t old_mask;
};

static void bsshd_child_guard_begin (struct bsshd_child_guard *g)
{
  struct sigaction chld_dfl;
  memset (&chld_dfl, 0, sizeof chld_dfl);
  chld_dfl.sa_handler = SIG_DFL;
  sigemptyset (&chld_dfl.sa_mask);
  sigaction (SIGCHLD, &chld_dfl, &g->old_action);

  sigset_t chld_set;
  sigemptyset (&chld_set);
  sigaddset (&chld_set, SIGCHLD);
  sigprocmask (SIG_BLOCK, &chld_set, &g->old_mask);
}

static void bsshd_child_guard_parent_end (struct bsshd_child_guard *g)
{
  sigprocmask (SIG_SETMASK, &g->old_mask, NULL);
  sigaction (SIGCHLD, &g->old_action, NULL);
}

static void bsshd_child_guard_child_end (struct bsshd_child_guard *g)
{
  sigprocmask (SIG_SETMASK, &g->old_mask, NULL);
}

static const char *nw (WORD_LIST **p)
{
  if (!p || !*p) return NULL;
  const char *w = (*p)->word->word;
  *p = (*p)->next;
  return w;
}

static void on_term (int sig)
{
  (void) sig;
  stop_server = 1;
}

static void on_hup (int sig)
{
  (void) sig;
  reload_server = 1;
}

static void install_term_handlers (void)
{
  struct sigaction sa;
  memset (&sa, 0, sizeof sa);
  sa.sa_handler = on_term;
  sigemptyset (&sa.sa_mask);
  sigaction (SIGTERM, &sa, NULL);
  sigaction (SIGINT, &sa, NULL);
  memset (&sa, 0, sizeof sa);
  sa.sa_handler = on_hup;
  sigemptyset (&sa.sa_mask);
  sigaction (SIGHUP, &sa, NULL);
}

static void bsshd_install_default_term_handlers (void)
{
  struct sigaction sa;
  memset (&sa, 0, sizeof sa);
  sa.sa_handler = SIG_DFL;
  sigemptyset (&sa.sa_mask);
  sigaction (SIGTERM, &sa, NULL);
  sigaction (SIGINT, &sa, NULL);
  sigaction (SIGHUP, &sa, NULL);
}

/* SIG_IGN and a nonempty mask survive exec. This builtin can be started
   with SIGHUP and SIGQUIT already ignored, so the session child resets
   every disposition and the mask before the user's shell or command. */
static void
bsshd_session_child_signals (void)
{
  sigset_t empty;
  struct sigaction sa;
  int sig;

  sigemptyset (&empty);
  sigprocmask (SIG_SETMASK, &empty, NULL);
  memset (&sa, 0, sizeof sa);
  sa.sa_handler = SIG_DFL;
  sigemptyset (&sa.sa_mask);
  for (sig = 1; sig < NSIG; sig++)
    {
      if (sig == SIGKILL || sig == SIGSTOP)
        continue;
      sigaction (sig, &sa, NULL);
    }
}

/* Login records for logname. The guest kernel has no audit login UID, so
   a root sshd leaves one record per session in a root-owned directory:
   the file is named by the session ID and holds the login UID and the
   start time of the session leader, which logname checks against /proc so
   a stale record never matches a later process that reuses the ID. An
   ordinary user cannot create or change one; logname also ignores any
   record that is not root-owned. The directory is fixed (logname has the
   same path), not taken from the environment. */
#define BSSHD_LOGIN_DIR "/var/run/bash-os-login"

/* Field 22 of /proc/PID/stat, or 0 when it cannot be read. */
static unsigned long long
bsshd_proc_start_time (pid_t pid)
{
  char path[64], buf[1024];
  snprintf (path, sizeof path, "/proc/%ld/stat", (long) pid);
  int fd = open (path, O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return 0;
  ssize_t n = read (fd, buf, sizeof buf - 1);
  close (fd);
  if (n <= 0)
    return 0;
  buf[n] = '\0';
  char *p = strrchr (buf, ')');
  if (!p)
    return 0;
  p++;
  /* p is at field 3; skip fields 3..21 */
  for (int field = 3; field < 22; field++)
    {
      while (*p == ' ')
        p++;
      while (*p && *p != ' ')
        p++;
    }
  while (*p == ' ')
    p++;
  return strtoull (p, NULL, 10);
}

/* Records outlive a session whose leader has exited; logname ignores
   them (the start time no longer matches), and each new session removes
   them here. Runs as root in a root-owned directory. */
static void
bsshd_login_record_prune (void)
{
  DIR *dir = opendir (BSSHD_LOGIN_DIR);
  if (!dir)
    return;
  struct dirent *de;
  while ((de = readdir (dir)))
    {
      char *end;
      errno = 0;
      long pid = strtol (de->d_name, &end, 10);
      if (de->d_name[0] < '1' || de->d_name[0] > '9' || errno || pid <= 0 ||
          (*end && strcmp (end, ".tmp")))
        continue;
      unsigned long long live = bsshd_proc_start_time ((pid_t) pid), start = 0;
      if (live && !*end)
        {
          char path[128], buf[96];
          snprintf (path, sizeof path, "%s/%s", BSSHD_LOGIN_DIR, de->d_name);
          int fd = open (path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
          if (fd >= 0)
            {
              ssize_t n = read (fd, buf, sizeof buf - 1);
              close (fd);
              unsigned long uid;
              if (n > 0)
                {
                  buf[n] = '\0';
                  if (sscanf (buf, "uid=%lu start=%llu", &uid, &start) != 2)
                    start = 0;
                }
            }
        }
      if (!live || (!*end && start != live))
        unlinkat (dirfd (dir), de->d_name, 0);
    }
  closedir (dir);
}

static void
bsshd_login_record_write (const bsshd_target_user *target)
{
  struct stat st;
  char path[128], tmp[160], line[96];
  if (!target || !target->enabled || geteuid () != 0 || getsid (0) != getpid ())
    return;
  unsigned long long start = bsshd_proc_start_time (getpid ());
  if (!start)
    return;
  /* Readable by every user, whatever umask the daemon runs with. */
  if (mkdir (BSSHD_LOGIN_DIR, 0755) == 0)
    chmod (BSSHD_LOGIN_DIR, 0755);
  else if (errno != EEXIST)
    return;
  if (lstat (BSSHD_LOGIN_DIR, &st) < 0 || !S_ISDIR (st.st_mode) ||
      st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)))
    return;
  bsshd_login_record_prune ();
  snprintf (path, sizeof path, "%s/%ld", BSSHD_LOGIN_DIR, (long) getpid ());
  snprintf (tmp, sizeof tmp, "%s.tmp", path);
  int len = snprintf (line, sizeof line, "uid=%lu start=%llu\n",
                      (unsigned long) target->user.uid, start);
  unlink (tmp);
  int fd = open (tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
  if (fd < 0)
    return;
  int ok = fchmod (fd, 0644) == 0 && write (fd, line, (size_t) len) == (ssize_t) len;
  if (close (fd) < 0)
    ok = 0;
  if (!ok || rename (tmp, path) < 0)
    unlink (tmp);
}

/* Every session child: a session and process group of its own, as a
   login gives on other systems, so sid/pgid selections (pgrep -s 0,
   kill 0) cover only this session and not /init or the listener. Then
   the login record, written while the child may still be root. A pty
   child has already called setsid before opening its terminal. */
static void
bsshd_session_child_enter (const bsshd_target_user *target)
{
  if (getsid (0) != getpid ())
    setsid ();
  bsshd_login_record_write (target);
}

/* A descriptor the server made for this session (a pipe, or the file that
   holds the collected input) is given to the user the session runs as,
   while the child is still root. The kernel checks the inode's owner and
   mode when the command reopens its streams through /dev/stdout,
   /dev/stderr, /dev/stdin or /dev/fd/N, so streams left with root's 0600
   refuse that with EACCES; an OpenSSH session's pipes are made by a
   process that already runs as the user. Only descriptors made here are
   passed, never one inherited from the listener, and the mode stays 0600:
   the user may reopen them, nobody else. */
static void
bsshd_give_session_fd (int fd, const bsshd_target_user *target)
{
  struct stat st;
  if (!target || !target->enabled || geteuid () != 0 || fd < 0)
    return;
  if (fstat (fd, &st) < 0 || !(S_ISFIFO (st.st_mode) || S_ISREG (st.st_mode)))
    return;
  if (fchown (fd, target->user.uid, target->user.gid) == 0)
    fchmod (fd, S_IRUSR | S_IWUSR);
}

/* The pty slave of a session belongs to the user for the session, group
   tty and mode 0620 (0600 and the user's group with no tty group), as
   sshd(8) gives it; its earlier owner, group and mode come back when the
   session ends. */
typedef struct {
  char path[64];
  uid_t uid;
  gid_t gid;
  mode_t mode;
  int changed;
} bsshd_pty_owner;

static void
bsshd_pty_give (const char *slave, const bsshd_target_user *target,
                bsshd_pty_owner *saved)
{
  struct stat st;
  saved->changed = 0;
  if (!slave || !target || !target->enabled || geteuid () != 0)
    return;
  if (snprintf (saved->path, sizeof saved->path, "%s", slave)
      >= (int) sizeof saved->path)
    return;
  if (stat (slave, &st) < 0 || !S_ISCHR (st.st_mode))
    return;
  saved->uid = st.st_uid;
  saved->gid = st.st_gid;
  saved->mode = st.st_mode & 07777;
  struct group *gr = getgrnam ("tty");
  gid_t gid = gr ? gr->gr_gid : target->user.gid;
  mode_t mode = gr ? (S_IRUSR | S_IWUSR | S_IWGRP) : (S_IRUSR | S_IWUSR);
  if (chown (slave, target->user.uid, gid) < 0)
    return;
  saved->changed = 1;
  chmod (slave, mode);
}

static void
bsshd_pty_restore (bsshd_pty_owner *saved)
{
  if (!saved || !saved->changed)
    return;
  if (chown (saved->path, saved->uid, saved->gid) == 0)
    chmod (saved->path, saved->mode);
  saved->changed = 0;
}

static const char *bsshd_runtime_dir (void)
{
  const char *env = getenv ("BASHSSHD_RUN_DIR");
  static char fallback[64];
  if (env && *env)
    return env;
  snprintf (fallback, sizeof fallback, "/tmp/sshd-%ld", (long) getuid ());
  return fallback;
}

static int bsshd_mkdir_if_needed (const char *path, mode_t mode)
{
  if (mkdir (path, mode) == 0 || errno == EEXIST)
    return 0;
  return -1;
}

static int bsshd_ensure_runtime_dir (void)
{
  const char *dir = bsshd_runtime_dir ();
  char sessions[512];
  if (bsshd_mkdir_if_needed (dir, 0700) < 0)
    return -1;
  snprintf (sessions, sizeof sessions, "%s/sessions", dir);
  if (bsshd_mkdir_if_needed (sessions, 0700) < 0)
    return -1;
  return 0;
}

static void bsshd_pidfile_path (char *path, size_t psz)
{
  snprintf (path, psz, "%s/pid", bsshd_runtime_dir ());
}

static void bsshd_write_pidfile (void)
{
  if (bsshd_ensure_runtime_dir () < 0)
    return;
  char path[512], tmp[512];
  bsshd_pidfile_path (path, sizeof path);
  snprintf (tmp, sizeof tmp, "%s.tmp", path);
  FILE *f = fopen (tmp, "w");
  if (!f)
    return;
  fprintf (f, "%ld\n", (long) getpid ());
  if (fclose (f) == 0)
    rename (tmp, path);
  else
    unlink (tmp);
}

static void bsshd_unlink_pidfile (void)
{
  char path[512];
  bsshd_pidfile_path (path, sizeof path);
  unlink (path);
}

/* The connections that are being served, each by a child. Until the login the
   child says through a pipe how it goes: which account was refused, or has
   logged in. */
struct bsshd_news { uint64_t account; int logged_in; };
static struct bsshd_served { pid_t pid; int fd; int logged_in; char ip[48]; } *g_served;
static size_t g_n_served, g_max_served;
static int g_news_fd = -1;                     /* in the child */

static int
bsshd_served_room (void)
{
  if (g_n_served < g_max_served)
    return 0;
  size_t want = g_max_served ? 2 * g_max_served : 16;
  struct bsshd_served *more = realloc (g_served, want * sizeof *more);
  if (!more)
    return -1;
  g_served = more;
  g_max_served = want;
  return 0;
}

static void
bsshd_tell (const char *user, int logged_in)
{
  struct bsshd_news news = { 14695981039346656037ULL, logged_in };
  for (const unsigned char *p = (const unsigned char *) user; p && *p; p++)
    news.account = (news.account ^ *p) * 1099511628211ULL;
  /* The listener may be gone, for a restart perhaps, or since --max-conn is
     reached. That is no reason to end this login. */
  struct sigaction ignore = { .sa_handler = SIG_IGN }, before;
  sigaction (SIGPIPE, &ignore, &before);
  if (g_news_fd >= 0)
    while (write (g_news_fd, &news, sizeof news) < 0 && errno == EINTR)
      ;
  sigaction (SIGPIPE, &before, NULL);
  if (logged_in && g_news_fd >= 0)
    {
      close (g_news_fd);
      g_news_fd = -1;
    }
}

/* Hear what the children say, and take in those that have ended. */
static void
bsshd_reap_children (long window_s)
{
  for (size_t i = 0; i < g_n_served;)
    {
      struct bsshd_served *c = &g_served[i];
      struct bsshd_news news;
      pid_t got = waitpid (c->pid, NULL, WNOHANG);
      int ended = got > 0 || (got < 0 && errno != EINTR);
      while (c->fd >= 0 && read (c->fd, &news, sizeof news) == (ssize_t) sizeof news)
        {
          int slot = c->ip[0] ? bsshd_peer_slot (c->ip) : -1;
          if (news.logged_in)
            {
              c->logged_in = 1;
              close (c->fd);
              c->fd = -1;
              if (slot >= 0) bsshd_peer_clear (slot, news.account);
            }
          else if (slot >= 0)
            bsshd_peer_record_fail (slot, news.account, window_s, time (NULL));
        }
      if (!ended)
        {
          i++;
          continue;
        }
      if (c->fd >= 0) close (c->fd);
      g_served[i] = g_served[--g_n_served];
    }
}

/* How many sessions one connection may have at a time. */
static int g_max_sessions = 10;

/* MaxStartups START:RATE:FULL. So many connections may be there without a
   login: from START on RATE of a hundred new ones are turned away, more and
   more of them, and all when there are FULL. */
static struct { int start, rate, full; } g_startups = { 10, 30, 100 };

static int
bsshd_read_startups (const char *text)
{
  int v[3], n = 0;
  for (const char *p = text; n < 3; p++)
    {
      size_t digits = strspn (p, "0123456789");
      if (!digits || digits > 8) return -1;
      v[n++] = atoi (p);
      p += digits;
      if (!*p) break;
      if (*p != ':' || n == 3) return -1;
    }
  if (n == 1) { v[1] = 100; v[2] = v[0]; }
  if (n == 2 || v[0] < 1 || v[1] < 1 || v[1] > 100 || v[2] < v[0]) return -1;
  g_startups.start = v[0];
  g_startups.rate = v[1];
  g_startups.full = v[2];
  return 0;
}

/* Is there no room for one more client that has not logged in? */
static int
bsshd_too_many_startups (void)
{
  static int told;
  int n = 0;
  for (size_t i = 0; i < g_n_served; i++)
    n += !g_served[i].logged_in;
  if (n < g_startups.start)
    return told = 0;
  if (n < g_startups.full)
    {
      unsigned dice = 0;
      int share = g_startups.rate + (int) ((long long) (100 - g_startups.rate)
                  * (n - g_startups.start) / (g_startups.full - g_startups.start));
      if (getrandom (&dice, sizeof dice, GRND_NONBLOCK) != (ssize_t) sizeof dice)
        dice = 0;
      if ((int) (dice % 100) >= share)
        return 0;
    }
  if (!told)
    fprintf (stderr, "sshd: %d connections without a login, new ones are turned away (MaxStartups)\n", n);
  return told = 1;
}

/* Only there to end the waiting for the next connection. */
static void
bsshd_on_child (int sig)
{
  (void) sig;
}

static void bsshd_session_path (const char *id, char *path, size_t psz)
{
  snprintf (path, psz, "%s/sessions/%s", bsshd_runtime_dir (), id);
}

static void bsshd_session_record (char *id, size_t idsz,
                                  const char *kind, const char *peer)
{
  if (idsz)
    snprintf (id, idsz, "%ld-%ld", (long) getpid (), (long) time (NULL));
  if (bsshd_ensure_runtime_dir () < 0 || !idsz)
    return;
  char path[512], tmp[512];
  bsshd_session_path (id, path, sizeof path);
  snprintf (tmp, sizeof tmp, "%s.tmp", path);
  FILE *f = fopen (tmp, "w");
  if (!f)
    return;
  fprintf (f, "id=%s\npid=%ld\nkind=%s\npeer=%s\nstarted=%ld\n",
           id, (long) getpid (), kind ? kind : "unknown",
           peer ? peer : "unknown", (long) time (NULL));
  if (fclose (f) == 0)
    rename (tmp, path);
  else
    unlink (tmp);
}

static void bsshd_session_remove (const char *id)
{
  if (!id || !*id)
    return;
  char path[512];
  bsshd_session_path (id, path, sizeof path);
  unlink (path);
}

static int blob_append (blob *b, const void *p, size_t n)
{
  if (!n) return 0;
  if (b->n + n + 1 > b->cap)
    {
      size_t nc = b->cap ? b->cap * 2 : 4096;
      while (nc < b->n + n + 1) nc *= 2;
      char *q = realloc (b->p, nc);
      if (!q) return -1;
      b->p = q; b->cap = nc;
    }
  memcpy (b->p + b->n, p, n);
  b->n += n;
  b->p[b->n] = '\0';
  return 0;
}

static int write_all (int fd, const void *p, size_t n)
{
  const char *s = p;
  while (n)
    {
      ssize_t w = write (fd, s, n);
      if (w < 0 && errno == EINTR) continue;
      if (w < 0) return -1;
      s += w; n -= (size_t) w;
    }
  return 0;
}

static int write_blob_temp (const blob *b, char *path, size_t psz)
{
  snprintf (path, psz, "/tmp/sshd-in-XXXXXX");
  int fd = mkstemp (path);
  if (fd < 0) return -1;
  int rc = write_all (fd, b->p ? b->p : "", b->n);
  if (close (fd) < 0) rc = -1;
  return rc;
}

/* --- F06 item 3 slice 1: AcceptEnv allow-list + accepted session env -------
   The client may request environment variables (SSH_CHANNEL_REQUEST_ENV). We
   honor only names matching the AcceptEnv allow-list (sshd_config, one pattern
   per line; fnmatch globs like `LC_*`), fail-closed on everything else (a
   rejected request is replied-default, never silently swallowed). Accepted
   vars are stashed here and applied to the command child in run_local. State is
   file-scope (the encrypted connection handler + run_local share one process,
   reset per channel). */
#define BSSHD_MAX_ACCEPTENV 32
#define BSSHD_MAX_SESSENV   32
static char g_acceptenv[BSSHD_MAX_ACCEPTENV][64];
static int  g_n_acceptenv = 0;
static char *g_sessenv_name[BSSHD_MAX_SESSENV];
static char *g_sessenv_val[BSSHD_MAX_SESSENV];
static int  g_n_sessenv = 0;

/* F06 item 5: cipher/kex/rekey allow-list policy from sshd_config. Empty string
   = unset (use libssh defaults). Applied at bind setup (ciphers/macs/kex) and
   per accepted session (rekey). Unknown/disallowed names → fail-closed (the run
   refuses to start). */
static char g_ssh_ciphers[1024];
static char g_ssh_macs[1024];
static char g_ssh_kex[1024];
static uint64_t g_ssh_rekey_data = 0;   /* bytes; 0 = unset */

/* F06 item 2: multiple HostKey directives (rotation / algorithm choice).
   libssh keeps one host key per algorithm; each is applied at bind. */
#define BSSHD_MAX_HOSTKEYS 8
/* As many again for the command line. */
static char g_hostkeys[2 * BSSHD_MAX_HOSTKEYS][1024];
static int  g_n_hostkeys = 0;

/* sshd_config security directives and their defaults. */
static int  g_permit_root = 1;     /* 0=no, 1=yes (default), 2=prohibit-password */
static unsigned g_authority_v2_encoding; /* explicit new protocol; zero keeps legacy behavior */
static int g_authority_v2_qualification;

/* authority-route.h rules 2 and 7. Without an explicit flag, encrypted
 * password authentication is committed to the versioned protocol as soon as
 * its production node is seen: at startup, before each connection is forked,
 * and again in the connection process. The listener never clears it. */
static void
bsshd_route_latch (void)
{
  if (!g_authority_v2_encoding && bashos_route_present (BASHOS_ROUTE_IDENTITY_NODE))
    g_authority_v2_encoding = BASHOS_AUTH_V2_STANDARD_PHC;
}
static long g_max_auth_tries = 6;  /* refused requests per connection, as OpenSSH */
static long g_login_grace_s = 120; /* seconds until the login, 0 = for ever */
static int  g_permit_tty = 1;      /* 0 = refuse PTY requests globally */
static char g_banner_path[512];    /* empty = no pre-auth banner */

/* Subsystem name -> command. `internal-sftp` is this server's SFTP
   implementation. Any other command is executed directly. Absent means the
   request is refused: SFTP is not implicit. */
#define BSSHD_MAX_SUBSYS 8
struct bsshd_subsystem {
  char name[64];
  char command[512];
  int internal_sftp;
};
static struct bsshd_subsystem g_subsys[BSSHD_MAX_SUBSYS];
static int g_n_subsys = 0;

static int
bsshd_command_is_internal_sftp (const char *cmd)
{
  while (*cmd == ' ' || *cmd == '\t')
    cmd++;
  if (strncmp (cmd, "internal-sftp", 13) != 0)
    return 0;
  char next = cmd[13];
  return next == '\0' || next == ' ' || next == '\t';
}

static const struct bsshd_subsystem *
bsshd_subsystem_lookup (const char *name)
{
  if (!name || !*name)
    return NULL;
  for (int i = 0; i < g_n_subsys; i++)
    if (strcmp (g_subsys[i].name, name) == 0)
      return &g_subsys[i];
  return NULL;
}

/* F06 server-side Match: per-connection conditional overrides.
   `Match user LIST | address LIST | all` gates the directives that follow.
   Overrides use -1 = inherit the global baseline. Applied in the per-connection
   forked child (mutating the globals there is connection-local). v1 overrides
   PermitRootLogin/PermitTTY/AllowTcpForwarding/AllowAgentForwarding; auth-method
   directives in a Match block are not supported (they precede the user check). */
#define BSSHD_MAX_MATCH 16
struct bsshd_match_block {
  int  crit_all;
  char crit_user[1024]; /* list of patterns; "" = no user criterion */
  char crit_addr[1024]; /* list for bsshd_address_list; "" = none */
  unsigned seen;        /* directives that have their value, by index */
  int  ov_permit_root;  /* -1 inherit; else 0/1/2 */
  int  ov_permit_tty;   /* -1 inherit; else 0/1 */
  int  ov_allow_fwd;    /* -1 inherit; else 0/1 */
  int  ov_allow_agent;  /* -1 inherit; else 0/1 */
};
static struct bsshd_match_block g_match[BSSHD_MAX_MATCH];
static int g_n_match = 0;

/* What AllowTcpForwarding leaves to the client: to connect from here, to
   have a port opened here. */
#define BSSHD_FWD_LOCAL 1
#define BSSHD_FWD_REMOTE 2
#define BSSHD_FWD_ALL (BSSHD_FWD_LOCAL | BSSHD_FWD_REMOTE)
/* GatewayPorts: who can reach a port that a client has opened here. */
static enum { BSSHD_GW_NO, BSSHD_GW_YES, BSSHD_GW_CLIENT } g_gateway_ports;

static int
bsshd_host_pattern_match (const char *pat, const char *host)
{
  if (!pat || !host)
    return 0;
  if (*pat == '\0')
    return *host == '\0';
  if (*pat == '*')
    {
      while (pat[1] == '*') pat++;
      if (bsshd_host_pattern_match (pat + 1, host))
        return 1;
      return *host && bsshd_host_pattern_match (pat, host + 1);
    }
  if (*pat == '?')
    return *host && bsshd_host_pattern_match (pat + 1, host + 1);
  return *pat == *host && bsshd_host_pattern_match (pat + 1, host + 1);
}

/* Read ADDRESS or ADDRESS/BITS into 16 bytes, IPv4 as ::ffff:a.b.c.d. Return
   the number of leading bits that count, or -1: no address, or a network with
   bits set behind its length. */
static int
bsshd_read_network (const char *text, unsigned char out[16])
{
  char addr[INET6_ADDRSTRLEN];
  const char *slash = strchr (text, '/');
  size_t n = slash ? (size_t) (slash - text) : strlen (text);
  if (n >= sizeof addr) return -1;
  memcpy (addr, text, n);
  addr[n] = '\0';
  int skipped = 0;
  if (inet_pton (AF_INET, addr, out + 12) == 1)
    {
      memset (out, 0, 10);
      out[10] = out[11] = 0xff;
      skipped = 96;
    }
  else if (inet_pton (AF_INET6, addr, out) != 1)
    return -1;
  if (!slash) return 128;
  size_t digits = strspn (slash + 1, "0123456789");
  if (!digits || digits > 3 || slash[1 + digits]) return -1;
  int bits = atoi (slash + 1) + skipped;
  if (bits > 128) return -1;
  for (int i = bits; i < 128; i++)
    if (out[i / 8] & 0x80 >> i % 8) return -1;
  return bits;
}

/* Compare an address with a list of addresses, networks (ADDRESS/BITS) and
   patterns with * and ?, each with ! before it to exclude. Return 1 when it is
   in the list, 0 when not, -1 when it is excluded, wherever that stands, and
   -2 when something in the list is none of these: such a list is worth
   nothing, for who can say whom it was to keep out? With IP null the list is
   only read. */
static int
bsshd_address_list (const char *ip, const char *list)
{
  unsigned char have[16], want[16];
  int found = 0, excluded = 0;
  if (ip && bsshd_read_network (ip, have) != 128) return -2;
  for (const char *p = list;; p++)
    {
      char one[128];
      size_t n = 0;
      p += strspn (p, " \t");
      int not = *p == '!';
      for (p += not; *p && *p != ','; p++)
        {
          if (n + 1 >= sizeof one) return -2;
          one[n++] = (char) tolower ((unsigned char) *p);
        }
      one[n] = '\0';
      int hit, bits = bsshd_read_network (one, want);
      if (bits >= 0)
        {
          /* A wider IPv6 network holds no IPv4 client. */
          hit = ip && (bits >= 96 || strchr (ip, ':'));
          for (int i = 0; hit && i < bits; i++)
            hit = !((have[i / 8] ^ want[i / 8]) & 0x80 >> i % 8);
        }
      else
        {
          const char *pat = strncmp (one, "::ffff:", 7) ? one : one + 7;
          if (!strpbrk (pat, "*?")
              || pat[strspn (pat, strchr (pat, ':') ? "0123456789abcdef:.*?"
                                                    : "0123456789.*?")])
            return -2;
          hit = ip && bsshd_host_pattern_match (pat, ip);
        }
      if (hit && not) excluded = 1;
      if (hit) found = 1;
      if (!*p) break;
    }
  return excluded ? -1 : found;
}

/* The same for a list of patterns for a user's name. */
static int
bsshd_user_list (const char *user, const char *list)
{
  int found = 0;
  for (const char *p = list;; p++)
    {
      char one[1024];
      int not = *p == '!';
      p += not;
      size_t n = strcspn (p, ",");
      if (n >= sizeof one) return -1;
      memcpy (one, p, n);
      one[n] = '\0';
      p += n;
      if (bsshd_host_pattern_match (one, user))
        {
          if (not) return -1;
          found = 1;
        }
      if (!*p) break;
    }
  return found;
}

/* Apply matching Match blocks' overrides to the per-connection effective config.
   Of several blocks that match, the first with a value for a setting has it. */
static void
bsshd_match_apply (const char *peer_ip, const char *user,
                   int *permit_root, int *permit_tty, int *allow_fwd, int *allow_agent)
{
  int root = -1, tty = -1, fwd = -1, agent = -1;
  for (int i = 0; i < g_n_match; i++)
    {
      struct bsshd_match_block *mb = &g_match[i];
      int matched;
      if (mb->crit_all)
        matched = 1;
      else
        {
          matched = 1;
          if (mb->crit_user[0])
            { if (!user || !user[0] || bsshd_user_list (user, mb->crit_user) != 1) matched = 0; }
          if (matched && mb->crit_addr[0])
            { if (!peer_ip || !peer_ip[0] || bsshd_address_list (peer_ip, mb->crit_addr) != 1) matched = 0; }
          if (!mb->crit_user[0] && !mb->crit_addr[0]) matched = 0;
        }
      if (!matched) continue;
      if (root  < 0) root  = mb->ov_permit_root;
      if (tty   < 0) tty   = mb->ov_permit_tty;
      if (fwd   < 0) fwd   = mb->ov_allow_fwd;
      if (agent < 0) agent = mb->ov_allow_agent;
    }
  if (root  >= 0) *permit_root = root;
  if (tty   >= 0) *permit_tty  = tty;
  if (fwd   >= 0) *allow_fwd   = fwd;
  if (agent >= 0) *allow_agent = agent;
}

/* A portable, safe env NAME: [A-Za-z_][A-Za-z0-9_]* (no '=', no shell meta). */
static int bsshd_env_name_valid (const char *n)
{
  if (!n || !*n || !(isalpha ((unsigned char) *n) || *n == '_')) return 0;
  for (const char *c = n; *c; c++)
    if (!(isalnum ((unsigned char) *c) || *c == '_')) return 0;
  return 1;
}

static int bsshd_acceptenv_allows (const char *name)
{
  /* OpenSSH default AcceptEnv is empty; we ship a safe locale/term default so
     interactive sessions get sane defaults out of the box. Operators tighten or
     widen via AcceptEnv lines. */
  static const char *defaults[] = { "LANG", "LANGUAGE", "LC_*", "TERM", NULL };
  if (!bsshd_env_name_valid (name)) return 0;
  if (g_n_acceptenv == 0)
    {
      for (int i = 0; defaults[i]; i++)
        if (fnmatch (defaults[i], name, 0) == 0) return 1;
      return 0;
    }
  for (int i = 0; i < g_n_acceptenv; i++)
    if (fnmatch (g_acceptenv[i], name, 0) == 0) return 1;
  return 0;
}

/* OpenSSH puts the accepted TCP tuple in the session environment even when
   the command has no pty (g1-009). SSH_TTY is set only by the pty path.
   Filled from getpeername/getsockname on the accepted socket. */
static char g_ssh_client_env[160];
static char g_ssh_connection_env[300];
static int g_ssh_have_conn;

static void
bsshd_sockaddr_ip_port (const struct sockaddr_storage *ss, char *ip, size_t iplen, int *port)
{
  if (ip && iplen)
    ip[0] = '\0';
  if (port)
    *port = 0;
  if (!ss)
    return;
  if (ss->ss_family == AF_INET)
    {
      const struct sockaddr_in *a = (const struct sockaddr_in *) ss;
      if (ip && iplen)
        inet_ntop (AF_INET, &a->sin_addr, ip, (socklen_t) iplen);
      if (port)
        *port = ntohs (a->sin_port);
    }
  else if (ss->ss_family == AF_INET6)
    {
      const struct sockaddr_in6 *a = (const struct sockaddr_in6 *) ss;
      struct in_addr v4;
      if (ip && iplen && bsshd_mapped_address (ss, &v4))
        inet_ntop (AF_INET, &v4, ip, (socklen_t) iplen);
      else if (ip && iplen)
        inet_ntop (AF_INET6, &a->sin6_addr, ip, (socklen_t) iplen);
      if (port)
        *port = ntohs (a->sin6_port);
    }
}

static void
bsshd_record_ssh_connection (int fd)
{
  struct sockaddr_storage peer, local;
  socklen_t pl = sizeof peer, ll = sizeof local;
  char cip[64], sip[64];
  int cport = 0, sport = 0;
  g_ssh_have_conn = 0;
  cip[0] = sip[0] = '\0';
  if (getpeername (fd, (struct sockaddr *) &peer, &pl) < 0)
    return;
  if (getsockname (fd, (struct sockaddr *) &local, &ll) < 0)
    return;
  bsshd_sockaddr_ip_port (&peer, cip, sizeof cip, &cport);
  bsshd_sockaddr_ip_port (&local, sip, sizeof sip, &sport);
  if (!cip[0] || !sip[0])
    return;
  snprintf (g_ssh_client_env, sizeof g_ssh_client_env, "%s %d %d", cip, cport, sport);
  snprintf (g_ssh_connection_env, sizeof g_ssh_connection_env,
            "%s %d %s %d", cip, cport, sip, sport);
  g_ssh_have_conn = 1;
}

/* The environment of a session is made afresh. Of the daemon's own only what
   says nothing about whoever started it is passed on: the rest may hold
   passwords and tokens that are no business of those who log in. It is built
   by hand, as setenv() in a forked child does not reach execve() in the
   static build. */
extern char **environ;
/* PermitUserEnvironment: the names that the environment="NAME=VALUE" of a key
   and ~/.ssh/environment may set. */
static char g_user_env[1024];
static const char *g_key_env = "";
/* What the client wanted, when the key has a command of its own. */
static const char *g_original_command;
/* The kind of terminal the client has asked for. */
static char g_pty_term[128];

static void
bsshd_env_put (char **envp, int *n, const char *name, const char *value)
{
  size_t len = strlen (name);
  char *s;
  if (asprintf (&s, "%s=%s", name, value) < 0)
    return;
  for (int i = 0; i < *n; i++)
    if (!strncmp (envp[i], s, len + 1))
      {
        envp[i] = s;
        return;
      }
  envp[(*n)++] = s;
  envp[*n] = NULL;
}

static void
bsshd_env_put_user (char **envp, int *n, const char *line)
{
  char *name = strndup (line, strcspn (line, "="));
  if (name && line[strlen (name)] && bsshd_user_list (name, g_user_env) == 1)
    bsshd_env_put (envp, n, name, line + strlen (name) + 1);
  free (name);
}

/* ~/.ssh/environment, as the user reads it; null when there is none. */
static char *
bsshd_user_env_file (const bsshd_target_user *target)
{
  char path[PATH_MAX], *text;
  struct stat st;
  if (!g_user_env[0] || !target || !target->enabled
      || (size_t) snprintf (path, sizeof path, "%s/.ssh/environment", target->user.home) >= sizeof path)
    return NULL;
  int fd = open (path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
  if (fd < 0) return NULL;
  size_t n = 0, size = 65536;
  text = fstat (fd, &st) == 0 && S_ISREG (st.st_mode) ? malloc (size) : NULL;
  while (text && n < size - 1)
    {
      ssize_t got = read (fd, text + n, size - 1 - n);
      if (got < 0 && errno == EINTR) continue;
      if (got <= 0) break;
      n += (size_t) got;
    }
  if (text) text[n] = '\0';
  close (fd);
  return text;
}

/* The language of this computer, from FILE with a NAME=VALUE in each line. Only
   the names of a language are taken, and no more than ROOM of them. */
static void
bsshd_env_language (char **envp, int *n, int room, const char *file)
{
  FILE *f = fopen (file, "re");
  char *line = NULL;
  size_t size = 0;
  while (f && *n < room && getline (&line, &size, f) >= 0)
    {
      char *name = line + strspn (line, " \t");
      if (!strncmp (name, "export ", 7)) name += 7 + strspn (name + 7, " \t");
      size_t len = strspn (name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_"), end = strcspn (name, "#\r\n");
      if (name[len] != '=' || !((len == 4 && !strncmp (name, "LANG", 4))
                                || (len == 8 && !strncmp (name, "LANGUAGE", 8))
                                || !strncmp (name, "LC_", 3)))
        continue;
      while (end > len + 1 && strchr (" \t", name[end - 1])) end--;
      name[end] = name[len] = '\0';
      char *value = name + len + 1;
      size_t held = strlen (value);
      if (held > 1 && (*value == '"' || *value == '\'') && value[held - 1] == *value)
        {
          value[held - 1] = '\0';
          value++;
        }
      bsshd_env_put (envp, n, name, value);
    }
  free (line);
  if (f) fclose (f);
}

static char **
bsshd_session_env (const bsshd_target_user *target, const char *xtra_n,
                   const char *xtra_v)
{
  int n = 0, size = 64 + g_n_sessenv;
  for (char **e = environ; e && *e; e++)
    size++;
  if (g_user_env[0])
    for (const char *p = g_key_env; *p; p += strlen (p) + 1)
      size++;
  char *file = bsshd_user_env_file (target);
  for (const char *p = file; p && *p; p++)
    size += *p == '\n';
  char **envp = calloc ((size_t) size, sizeof *envp);
  if (!envp)
    return NULL;
  /* What the client sends goes behind all else. The language the daemon
     itself was started with is not that of its sessions. */
  for (int i = 0; i < g_n_sessenv; i++)
    bsshd_env_put (envp, &n, g_sessenv_name[i], g_sessenv_val[i] ? g_sessenv_val[i] : "");
  bsshd_env_put (envp, &n, "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
  const char *zone = getenv ("TZ");
  if (zone)
    bsshd_env_put (envp, &n, "TZ", zone);
  if (g_pty_term[0])
    bsshd_env_put (envp, &n, "TERM", g_pty_term);
  if (target && target->enabled)
    {
      char mail[sizeof target->user.name + 16];
      snprintf (mail, sizeof mail, "/var/mail/%s", target->user.name);
      bsshd_env_put (envp, &n, "USER", target->user.name);
      bsshd_env_put (envp, &n, "LOGNAME", target->user.name);
      bsshd_env_put (envp, &n, "HOME", target->user.home[0] ? target->user.home : "/");
      bsshd_env_put (envp, &n, "SHELL", target->user.shell[0] ? target->user.shell : "/bin/bash");
      bsshd_env_put (envp, &n, "MAIL", mail);
    }
  else
    for (char **e = environ; e && *e; e++)
      if (!strncmp (*e, "HOME=", 5))
        bsshd_env_put (envp, &n, "HOME", *e + 5);
  if (g_user_env[0])
    {
      /* Of a name that the key has twice the first counts. */
      const char *first[256];
      int k = 0;
      for (const char *p = g_key_env; *p && k < 256; p += strlen (p) + 1)
        first[k++] = p;
      while (k--)
        bsshd_env_put_user (envp, &n, first[k]);
    }
  for (char *save, *line = file ? strtok_r (file, "\n", &save) : NULL; line;
       line = strtok_r (NULL, "\n", &save))
    {
      line += strspn (line, " \t");
      if (*line && *line != '#')
        bsshd_env_put_user (envp, &n, line);
    }
  bsshd_env_language (envp, &n, size - 8, "/etc/environment");
  bsshd_env_language (envp, &n, size - 8, "/etc/default/locale");
  /* Where the client comes from is not for the account to say. */
  if (g_ssh_have_conn)
    {
      bsshd_env_put (envp, &n, "SSH_CLIENT", g_ssh_client_env);
      bsshd_env_put (envp, &n, "SSH_CONNECTION", g_ssh_connection_env);
    }
  if (xtra_n)
    bsshd_env_put (envp, &n, xtra_n, xtra_v ? xtra_v : "");
  if (g_original_command)
    bsshd_env_put (envp, &n, "SSH_ORIGINAL_COMMAND", g_original_command);
  return envp;
}

static void bsshd_exec_child (const char *shell, const char *cmd,
                              const bsshd_target_user *target,
                              const char *xtra_n, const char *xtra_v)
{
  bsshd_session_child_signals ();
  char **envp = bsshd_session_env (target, xtra_n, xtra_v);
  if (!envp)
    return;

  /* An account has the shell of its line in passwd, and no other one when
     that does not start. */
  int only = target && target->enabled && target->user.shell[0];
  /* A shell for work is a login shell, by the dash before its name: it reads
     /etc/profile and the profile of the account, where the PATH of a
     restricted one is set. */
  const char *base = strrchr (shell, '/');
  char *name = NULL;
  if (asprintf (&name, "%s%s", cmd ? "" : "-", base ? base + 1 : shell) < 0)
    return;
  if (cmd)
    {
      char *av0[] = { name, "-c", (char *) cmd, (char *) 0 };
      execve (shell, av0, envp);
      if (only) return;
      { char *av1[] = { (char *) "bash", "-c", (char *) cmd, (char *) 0 }; execve ("/bin/bash", av1, envp); }
      { char *av2[] = { (char *) "sh", "-c", (char *) cmd, (char *) 0 }; execve ("/bin/sh", av2, envp); }
    }
  else                                          /* cmd==NULL → interactive login shell */
    {
      char *av0[] = { name, (char *) 0 };
      execve (shell, av0, envp);
      if (only) return;
      { char *av1[] = { (char *) "-bash", (char *) 0 }; execve ("/bin/bash", av1, envp); }
      { char *av2[] = { (char *) "-sh", (char *) 0 }; execve ("/bin/sh", av2, envp); }
    }
}

/* Split a Subsystem command on whitespace. Quotes group one argument.
   Returns the argument count, or -1 when there are too many. */
static int
bsshd_split_command (char *storage, char **argv, int max)
{
  int n = 0;
  char *p = storage;
  while (*p)
    {
      while (*p == ' ' || *p == '\t')
        p++;
      if (!*p)
        break;
      if (n >= max - 1)
        return -1;
      if (*p == '"' || *p == '\'')
        {
          char quote = *p++;
          argv[n++] = p;
          while (*p && *p != quote)
            p++;
          if (*p)
            *p++ = '\0';
        }
      else
        {
          argv[n++] = p;
          while (*p && *p != ' ' && *p != '\t')
            p++;
          if (*p)
            *p++ = '\0';
        }
    }
  argv[n] = NULL;
  return n;
}

/* Would SHELL run a program by its path? That of a closed account runs
   nothing, and a restricted one refuses the path, as it does cd. */
static int
bsshd_shell_runs (const char *shell)
{
  int st = 0;
  pid_t pid = fork ();
  if (pid == 0)
    {
      char *argv[] = { (char *) shell, "-c", "cd / && exit 43", NULL }, *envp[] = { NULL };
      bsshd_session_child_signals ();
      execve (shell, argv, envp);
      _exit (127);
    }
  while (pid > 0 && waitpid (pid, &st, 0) < 0)
    if (errno != EINTR)
      return 0;
  return pid > 0 && WIFEXITED (st) && WEXITSTATUS (st) == 43;
}

static int run_local (const char *cmd, const char *infile,
                      const bsshd_target_user *target, blob *out, blob *err)
{
  int op[2], ep[2];
  if (pipe (op) < 0 || pipe (ep) < 0) return 127;
  struct bsshd_child_guard guard;
  bsshd_child_guard_begin (&guard);
  pid_t pid = fork ();
  if (pid < 0) { bsshd_child_guard_parent_end (&guard); return 127; }
  if (pid == 0)
    {
      bsshd_child_guard_child_end (&guard);
      bsshd_session_child_enter (target);
      close (op[0]); close (ep[0]);
      if (infile)
        {
          int in = open (infile, O_RDONLY);
          if (in < 0) _exit (127);
          bsshd_give_session_fd (in, target);
          dup2 (in, STDIN_FILENO);
          close (in);
        }
      bsshd_give_session_fd (op[1], target);
      bsshd_give_session_fd (ep[1], target);
      dup2 (op[1], STDOUT_FILENO);
      dup2 (ep[1], STDERR_FILENO);
      close (op[1]); close (ep[1]);
      const char *shell = "/bin/bash";
      if (target && target->enabled)
        {
          char drop_err[BC_PD_ERR_MAX];
          if (target->user.home[0] && chdir (target->user.home) < 0)
            {
              fprintf (stderr, "sshd: chdir %s: %s\n",
                       target->user.home, strerror (errno));
              _exit (127);
            }
          if (geteuid () == 0 &&
              bc_privdrop_to_user (target->user.uid, target->user.gid,
                                   target->groups, target->ngroups,
                                   drop_err, sizeof drop_err) < 0)
            {
              fprintf (stderr, "sshd: privdrop %s: %s\n",
                       target->user.name, drop_err);
              _exit (127);
            }
          if (geteuid () != target->user.uid || getegid () != target->user.gid)
            _exit (127);
          shell = target->user.shell[0] ? target->user.shell : "/bin/bash";
        }
      /* Explicit-envp exec: login vars (USER/LOGNAME/HOME/SHELL) + AcceptEnv
         session vars. setenv()+execl() does not propagate here (see
         bsshd_exec_child). */
      bsshd_exec_child (shell, cmd, target, NULL, NULL);
      _exit (127);
    }
  close (op[1]); close (ep[1]);
  char buf[4096];
  for (;;)
    {
      ssize_t r = read (op[0], buf, sizeof buf);
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) break;
      if (blob_append (out, buf, (size_t) r) < 0) break;
    }
  for (;;)
    {
      ssize_t r = read (ep[0], buf, sizeof buf);
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) break;
      if (blob_append (err, buf, (size_t) r) < 0) break;
    }
  close (op[0]); close (ep[0]);
  int st = 0;
  pid_t w;
  while ((w = waitpid (pid, &st, 0)) < 0 && errno == EINTR) ;
  bsshd_child_guard_parent_end (&guard);
  if (w == pid && WIFEXITED (st)) return WEXITSTATUS (st);
  if (w == pid && WIFSIGNALED (st)) return 128 + WTERMSIG (st);
  return 127;
}

/* The same command with the channel on its streams, rather than a file
   going in and two blobs coming back. What the client sends reaches the
   command as it is sent, and what the command writes goes back at once —
   which is what a conversation needs. A protocol like git's answers what
   it has been told so far and then waits, so a far end whose output is
   only sent when the command exits can never take part in one: both sides
   wait for each other. Returns the command's status. */
/* Close the descriptors from FD up, which the child shares with sshd. */
static void
bsshd_close_from (int fd)
{
  struct rlimit files;
#ifdef SYS_close_range
  if (syscall (SYS_close_range, (unsigned) fd, ~0U, 0) == 0)
    return;
#endif
  long top = getrlimit (RLIMIT_NOFILE, &files) == 0
             && files.rlim_cur < 65536 ? (long) files.rlim_cur : 65536;
  for (; fd < top; fd++)
    close (fd);
}

/* A configuration of Debian names a program that a system with this shell
   alone does not have. The server built in does the same. */
static int
bsshd_debian_sftp_server (const char *path)
{
  return (!strcmp (path, "/usr/lib/openssh/sftp-server")
          || !strcmp (path, "/usr/lib/sftp-server"))
         && access (path, X_OK) < 0 && errno == ENOENT;
}

/* Tell the client how the command ended: with a status, or by a signal when
   RC is BSSHD_BY_SIGNAL and its number. */
enum { BSSHD_BY_SIGNAL = 1000 };
static int
bsshd_send_status (ssh_channel ch, int rc)
{
  static const struct { int number; const char *name; } known[] = {
    { SIGABRT, "ABRT" }, { SIGALRM, "ALRM" }, { SIGFPE, "FPE" }, { SIGHUP, "HUP" }, { SIGILL, "ILL" },
    { SIGINT, "INT" }, { SIGKILL, "KILL" }, { SIGPIPE, "PIPE" }, { SIGQUIT, "QUIT" }, { SIGSEGV, "SEGV" },
    { SIGTERM, "TERM" }, { SIGUSR1, "USR1" }, { SIGUSR2, "USR2" }
  };
  const char *name = "SIG@openssh.com";
  if (rc < BSSHD_BY_SIGNAL)
    return ssh_channel_request_send_exit_status (ch, rc);
  for (size_t i = 0; i < sizeof known / sizeof *known; i++)
    if (known[i].number == rc - BSSHD_BY_SIGNAL)
      name = known[i].name;
  return ssh_channel_request_send_exit_signal (ch, name, 0, "", "");
}

static int listen_tcp (const char *addr, const char *port)
{
  struct addrinfo hints, *res = NULL, *rp;
  memset (&hints, 0, sizeof hints);
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_PASSIVE;
  int gai = getaddrinfo (addr, port, &hints, &res);
  if (gai != 0) { builtin_error ("getaddrinfo %s:%s: %s", addr, port, gai_strerror (gai)); return -1; }
  int fd = -1;
  for (rp = res; rp; rp = rp->ai_next)
    {
      fd = socket (rp->ai_family, rp->ai_socktype | SOCK_CLOEXEC, rp->ai_protocol);
      if (fd < 0) continue;
      int yes = 1;
      setsockopt (fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
      if (bind (fd, rp->ai_addr, rp->ai_addrlen) == 0 && listen (fd, 16) == 0) break;
      close (fd); fd = -1;
    }
  freeaddrinfo (res);
  if (fd < 0) builtin_error ("listen %s:%s: %s", addr, port, strerror (errno));
  return fd;
}

#if BSSHD_HAVE_LIBSSH_SERVER
static int
bsshd_peer_name_port (int fd, char *host, size_t hostlen, int *port)
{
  struct sockaddr_storage ss;
  socklen_t sl = sizeof ss;
  if (host && hostlen)
    snprintf (host, hostlen, "127.0.0.1");
  if (port)
    *port = 0;
  if (getpeername (fd, (struct sockaddr *) &ss, &sl) < 0)
    return -1;
  if (host && hostlen)
    {
      void *src = NULL;
      if (ss.ss_family == AF_INET)
        src = &((struct sockaddr_in *) &ss)->sin_addr;
      else if (ss.ss_family == AF_INET6)
        src = &((struct sockaddr_in6 *) &ss)->sin6_addr;
      if (src)
        inet_ntop (ss.ss_family, src, host, (socklen_t) hostlen);
    }
  if (port)
    {
      if (ss.ss_family == AF_INET)
        *port = ntohs (((struct sockaddr_in *) &ss)->sin_port);
      else if (ss.ss_family == AF_INET6)
        *port = ntohs (((struct sockaddr_in6 *) &ss)->sin6_port);
    }
  return 0;
}

#endif

/* Open a key file without following a link and without emptying it yet. */
static int
bsshd_open_key_file (const char *path, int *made)
{
  int flags = O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
  int fd = open (path, flags | O_CREAT | O_EXCL, 0600);
  *made = fd >= 0;
  if (fd < 0 && errno == EEXIST)
    fd = open (path, flags);
  struct stat st;
  if (fd < 0)
    return -1;
  if (fstat (fd, &st) == 0 && S_ISREG (st.st_mode))
    return fd;
  close (fd);
  errno = EINVAL;
  return -1;
}

static int
bsshd_fill_key_file (int fd, mode_t mode, const char *text)
{
  return fchmod (fd, mode) < 0 || ftruncate (fd, 0) < 0
         || write_all (fd, text, strlen (text)) < 0 ? -1 : 0;
}

/* Write a new host key to PATH and its public half to PATH.pub. */
static int
bsshd_write_hostkey (const char *path, const char *type)
{
#if BSSHD_HAVE_LIBSSH_SERVER
  /* The three host key types Debian's sshd creates at install time. */
  enum ssh_keytypes_e kt = SSH_KEYTYPE_ED25519;
  int parameter = 0, fd = -1, pubfd = -1, rc = -1, made = 0, pubmade = 0;
  if (type && !strcasecmp (type, "rsa"))
    kt = SSH_KEYTYPE_RSA, parameter = 3072;
  else if (type && !strcasecmp (type, "ecdsa"))
    kt = SSH_KEYTYPE_ECDSA_P256, parameter = 256;
  else if (type && *type && strcasecmp (type, "ed25519"))
    { errno = EINVAL; return -1; }
  if (bsshd_libssh_ensure_initialized () < 0)
    { errno = EIO; return -1; }

  char pub[PATH_MAX], *priv64 = NULL, *pub64 = NULL, *line = NULL;
  int n = snprintf (pub, sizeof pub, "%s.pub", path);
  if (n <= 0 || (size_t) n >= sizeof pub)
    { errno = ENAMETOOLONG; return -1; }

  ssh_key key = NULL;
  if (ssh_pki_generate (kt, parameter, &key) != SSH_OK || !key
      || ssh_pki_export_privkey_base64_format (key, NULL, NULL, NULL, &priv64,
                                               SSH_FILE_FORMAT_OPENSSH) != SSH_OK
      || ssh_pki_export_pubkey_base64 (key, &pub64) != SSH_OK
      || asprintf (&line, "%s %s\n", ssh_key_type_to_char (ssh_key_type (key)), pub64) < 0)
    {
      line = NULL;
      errno = EIO;
      goto done;
    }
  /* Both files have to be usable before either is changed. */
  if ((fd = bsshd_open_key_file (path, &made)) >= 0
      && (pubfd = bsshd_open_key_file (pub, &pubmade)) >= 0
      && bsshd_fill_key_file (fd, 0600, priv64) == 0)
    rc = bsshd_fill_key_file (pubfd, 0644, line);

done:
  {
    int saved = errno;
    if (fd >= 0 && close (fd) < 0) rc = -1;
    if (pubfd >= 0) close (pubfd);
    if (rc < 0 && made) unlink (path);
    if (rc < 0 && pubmade) unlink (pub);
    if (priv64)
      explicit_bzero (priv64, strlen (priv64));
    ssh_string_free_char (priv64);
    ssh_string_free_char (pub64);
    free (line);
    ssh_key_free (key);
    errno = saved;
  }
  return rc;
#else
  (void) path; (void) type;
  errno = ENOSYS;
  return -1;
#endif
}

/* Versions up to 0.1.7 wrote a file here that is no key. */
static int
bsshd_is_placeholder (const char *path)
{
  char head[17] = "";
  int fd = open (path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
  ssize_t n = fd < 0 ? -1 : read (fd, head, sizeof head - 1);
  if (fd >= 0)
    close (fd);
  return n == (ssize_t) sizeof head - 1 && !strcmp (head, "BASHSSHD-HOSTKEY");
}

static int keygen (WORD_LIST *args)
{
  const char *path = NULL, *type = "ed25519", *w;
  while ((w = nw (&args)))
    {
      if ((!strcmp (w, "-f") || !strcmp (w, "-k")) && args) path = nw (&args);
      else if (!strcmp (w, "-t") && args) type = nw (&args);
      else if (!strcmp (w, "--encrypted")) ;   /* always so */
      else if (!path) path = w;
    }
  if (!path) { builtin_error ("keygen -f PATH"); return EX_USAGE; }
  if (bsshd_write_hostkey (path, type) < 0)
    {
      builtin_error ("keygen %s: %s", path, strerror (errno));
      return EXECUTION_FAILURE;
    }
  return EXECUTION_SUCCESS;
}

#if BSSHD_HAVE_LIBSSH_SERVER
typedef struct {
  int requested;
} bsshd_agent_req_state;

static void
bsshd_agent_req_cb (ssh_session session, ssh_channel channel, void *userdata)
{
  (void) session;
  (void) channel;
  bsshd_agent_req_state *st = (bsshd_agent_req_state *) userdata;
  if (st)
    st->requested = 1;
}

static int
bsshd_make_agent_listener (char *dir, size_t dirsz, char *path, size_t pathsz,
                           const bsshd_target_user *target)
{
  snprintf (dir, dirsz, "/tmp/sshd-agent-XXXXXX");
  if (!mkdtemp (dir))
    return -1;
  if (chmod (dir, 0700) < 0)
    return -1;
  snprintf (path, pathsz, "%s/agent.sock", dir);
  int fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return -1;
  struct sockaddr_un sa;
  memset (&sa, 0, sizeof sa);
  sa.sun_family = AF_UNIX;
  if (strlen (path) >= sizeof sa.sun_path)
    { close (fd); errno = ENAMETOOLONG; return -1; }
  snprintf (sa.sun_path, sizeof sa.sun_path, "%s", path);
  if (bind (fd, (struct sockaddr *) &sa, sizeof sa) < 0)
    { close (fd); return -1; }
  chmod (path, 0600);
  if (target && target->enabled)
    {
      chown (dir, target->user.uid, target->user.gid);
      chown (path, target->user.uid, target->user.gid);
    }
  if (listen (fd, 4) < 0)
    { close (fd); return -1; }
  return fd;
}

static void
bsshd_cleanup_agent_listener (int lfd, const char *path, const char *dir)
{
  if (lfd >= 0)
    close (lfd);
  if (path && path[0])
    unlink (path);
  if (dir && dir[0])
    rmdir (dir);
}

static int
bsshd_spawn_pty_shell (const bsshd_target_user *target, int rows, int cols,
                       const char *cmd, int *master_fd, bsshd_pty_owner *owner)
{
  int mfd = posix_openpt (O_RDWR | O_NOCTTY | O_CLOEXEC);
  if (mfd < 0)
    return -1;
  if (grantpt (mfd) < 0 || unlockpt (mfd) < 0)
    { close (mfd); return -1; }
  char *slave = ptsname (mfd);
  if (!slave)
    { close (mfd); return -1; }
  bsshd_pty_give (slave, target, owner);

  struct bsshd_child_guard guard;
  bsshd_child_guard_begin (&guard);
  pid_t pid = fork ();
  if (pid < 0)
    {
      bsshd_child_guard_parent_end (&guard);
      bsshd_pty_restore (owner);
      close (mfd);
      return -1;
    }
  if (pid == 0)
    {
      bsshd_child_guard_child_end (&guard);
      bsshd_install_default_term_handlers ();
      if (setsid () < 0)
        _exit (126);
      bsshd_session_child_enter (target);
      int sfd = open (slave, O_RDWR);
      if (sfd < 0)
        _exit (126);
      ioctl (sfd, TIOCSCTTY, 0);
      if (rows > 0 && cols > 0)
        {
          struct winsize ws;
          memset (&ws, 0, sizeof ws);
          ws.ws_row = (unsigned short) rows;
          ws.ws_col = (unsigned short) cols;
          ioctl (sfd, TIOCSWINSZ, &ws);
        }
      if (dup2 (sfd, STDIN_FILENO) < 0 ||
          dup2 (sfd, STDOUT_FILENO) < 0 ||
          dup2 (sfd, STDERR_FILENO) < 0)
        _exit (126);
      if (sfd > STDERR_FILENO)
        close (sfd);
      close (mfd);

      const char *shell = "/bin/bash";
      if (target && target->enabled)
        {
          char drop_err[BC_PD_ERR_MAX];
          if (target->user.home[0] && chdir (target->user.home) < 0)
            _exit (127);
          if (geteuid () == 0 &&
              bc_privdrop_to_user (target->user.uid, target->user.gid,
                                   target->groups, target->ngroups,
                                   drop_err, sizeof drop_err) < 0)
            _exit (127);
          if (geteuid () != target->user.uid || getegid () != target->user.gid)
            _exit (127);
          shell = target->user.shell[0] ? target->user.shell : "/bin/bash";
        }
      /* Interactive login shell via explicit-envp exec (cmd==NULL): login vars +
         AcceptEnv session vars. setenv()+execl() doesn't propagate here.
         SSH_TTY is the pty slave. A command without a pty does not get it. */
      char ttyname[64];
      snprintf (ttyname, sizeof ttyname, "%s", slave);
      bsshd_exec_child (shell, cmd, target, "SSH_TTY", ttyname);
      _exit (127);
    }
  bsshd_child_guard_parent_end (&guard);
  *master_fd = mfd;
  return pid;
}

/* The end of a word of authorized_keys: a character of ENDS outside of quotes.
   Of all that stands behind a backslash only a quote is special. Null when a
   quote is not closed. */
static char *
bsshd_ak_word_end (char *p, const char *ends)
{
  int quote = 0;
  for (; *p; p++)
    if (*p == '\\' && p[1] == '"')
      p++;
    else if (*p == '"')
      quote = !quote;
    else if (!quote && strchr (ends, *p))
      break;
  return quote ? NULL : p;
}

static char *
bsshd_next_ak_token (char **pp)
{
  char *p = *pp;
  while (*p == ' ' || *p == '\t') p++;
  if (!*p || *p == '\n')
    { *pp = p; return NULL; }
  char *start = p;
  p = bsshd_ak_word_end (p, " \t\n");
  if (!p)
    p = start + strlen (start);
  if (*p)
    *p++ = '\0';
  *pp = p;
  return start;
}

/* A list that cannot be read lets nobody in. */
static int
bsshd_from_allowed (const char *patterns, const char *peer)
{
  return patterns && peer && bsshd_address_list (peer, patterns) == 1;
}

/* Take the quotes from a value, which has to have them; a backslash goes only
   before a quote. */
static int
bsshd_dequote_option_value (char *s)
{
  if (!s || *s != '"') return 0;
  char *r = s + 1, *w = s;
  while (*r)
    {
      if (*r == '\\' && r[1] == '"')
        r++;
      else if (*r == '"')
        {
          if (r[1]) return 0;
          *w = '\0';
          return 1;
        }
      *w++ = *r++;
    }
  return 0; /* Missing closing quote. */
}

static int
bsshd_list_add (char *list, size_t size, const char *text)
{
  size_t used = 0;
  while (list[used]) used += strlen (list + used) + 1;
  size_t n = strlen (text) + 1;
  if (used + n + 1 > size) return 0;
  memcpy (list + used, text, n);
  list[used + n] = '\0';
  return 1;
}

/* Cut [HOST]:PORT in two. PORT is a number or *, which gives 0. For
   permitlisten the port may stand alone, for every host. */
static int
bsshd_host_port (char *text, char **host, int *port, int alone)
{
  char *colon = strrchr (text, ':'), *number = text;
  static char every[] = "*";
  *host = every;
  if (colon)
    {
      *colon = '\0';
      number = colon + 1;
      size_t n = strlen (text);
      if (*text == '[' && n > 1 && text[n - 1] == ']')
        {
          text[n - 1] = '\0';
          text++;
        }
      else if (*text == '[' || strchr (text, ':'))
        return 0;
      *host = text;
    }
  else if (!alone)
    return 0;
  if (!strcmp (number, "*"))
    {
      *port = 0;
      return 1;
    }
  size_t digits = strspn (number, "0123456789");
  if (!digits || digits > 5 || number[digits]) return 0;
  *port = atoi (number);
  return *port > 0 && *port < 65536;
}

/* May the holder of this key have HOST and PORT forwarded? An empty list
   allows all of them. */
static int
bsshd_forward_permitted (const char *list, const char *host, int port, int patterns)
{
  if (!*list) return 1;
  for (; *list; list += strlen (list) + 1)
    {
      char text[1024], *want;
      int number;
      snprintf (text, sizeof text, "%s", list);
      if (!bsshd_host_port (text, &want, &number, patterns)
          || (number && number != port))
        continue;
      if (patterns ? bsshd_host_pattern_match (want, host)
          : !strcmp (want, "*") || !strcmp (want, host))
        return 1;
    }
  return 0;
}

/* YYYYMMDD[HHMM[SS]], in the time of this place or, with a Z behind it, in
   UTC. Return -1 when it is none. */
static time_t
bsshd_read_expiry (const char *text)
{
  struct tm tm = { .tm_isdst = -1 };
  size_t n = strspn (text, "0123456789");
  int utc = text[n] == 'Z' || text[n] == 'z';
  if (text[n + (size_t) utc] || (n != 8 && n != 12 && n != 14)) return -1;
  int v[6] = { 0, 0, 0, 0, 0, 0 };
  for (size_t i = 0, k = 0; i < n; k++)
    for (size_t end = i + (k ? 2 : 4); i < end; i++)
      v[k] = v[k] * 10 + text[i] - '0';
  if (v[1] < 1 || v[1] > 12 || v[2] < 1 || v[2] > 31 || v[3] > 23 || v[4] > 59 || v[5] > 59)
    return -1;
  tm.tm_year = v[0] - 1900;
  tm.tm_mon = v[1] - 1;
  tm.tm_mday = v[2];
  tm.tm_hour = v[3];
  tm.tm_min = v[4];
  tm.tm_sec = v[5];
  time_t t = utc ? timegm (&tm) : mktime (&tm);
  return t > 0 ? t : -1;
}

/* Read the options before a key. Return 0 when the key does not count: for
   this client, any more, or since something in them is unknown or wrong and
   may have been meant to restrict it. */
static int
bsshd_apply_authorized_key_options (const char *optspec, const char *peer,
                                    enum ssh_keytypes_e type,
                                    bsshd_authz_options *opts)
{
  if (!optspec || !*optspec)
    return 1;
  char buf[8192];
  size_t length = strlen (optspec);
  if (length >= sizeof buf) return 0;
  memcpy (buf, optspec, length + 1);
  int from_seen = 0;
  for (char *p = buf, *next; p; p = next)
    {
      char *end = bsshd_ak_word_end (p, ",");
      if (!end) return 0;
      next = *end ? end + 1 : NULL;
      *end = '\0';
      if (!*p) continue;
      char *value = strchr (p, '=');
      if (value)
        {
          *value++ = '\0';
          if (!bsshd_dequote_option_value (value)) return 0;
        }
      if (!value)
        {
          int no = !strncasecmp (p, "no-", 3);
          const char *name = no ? p + 3 : p;
          if (!strcasecmp (p, "restrict"))
            opts->no_pty = opts->no_agent_forwarding = opts->no_port_forwarding = 1;
          else if (!strcasecmp (name, "pty"))
            opts->no_pty = no;
          else if (!strcasecmp (name, "agent-forwarding"))
            opts->no_agent_forwarding = no;
          else if (!strcasecmp (name, "port-forwarding"))
            opts->no_port_forwarding = no;
          else if (!strcasecmp (name, "X11-forwarding") || !strcasecmp (name, "user-rc"))
            ;                   /* there is neither here */
          else if (!strcasecmp (p, "no-touch-required"))
            ;                   /* the touch is asked for all the same */
          else if (!strcasecmp (p, "verify-required"))
            {
              /* Whether a security key has asked for its PIN is not known here. */
              if (type == SSH_KEYTYPE_SK_ECDSA || type == SSH_KEYTYPE_SK_ED25519
                  || type == SSH_KEYTYPE_SK_ECDSA_CERT01
                  || type == SSH_KEYTYPE_SK_ED25519_CERT01)
                return 0;
            }
          else
            return 0;
        }
      else if (!strcasecmp (p, "command"))
        {
          if (opts->forced++) return 0;
          memcpy (opts->forced_command, value, strlen (value) + 1);
        }
      else if (!strcasecmp (p, "from"))
        {
          if (from_seen++ || !bsshd_from_allowed (value, peer)) return 0;
        }
      else if (!strcasecmp (p, "expiry-time"))
        {
          time_t t = bsshd_read_expiry (value);
          if (t < 0) return 0;
          if (!opts->expiry || t < opts->expiry) opts->expiry = t;
        }
      else if (!strcasecmp (p, "permitopen") || !strcasecmp (p, "permitlisten"))
        {
          int listening = !strcasecmp (p, "permitlisten"), port;
          char text[1024], *host;
          if (strlen (value) >= sizeof text) return 0;
          strcpy (text, value);
          if (!bsshd_host_port (text, &host, &port, listening)
              || (!listening && !*host)
              || !bsshd_list_add (listening ? opts->listen : opts->open,
                                  sizeof opts->open, value))
            return 0;
        }
      else if (!strcasecmp (p, "environment"))
        {
          size_t n = strspn (value, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_");
          if (!n || value[n] != '=' || !bsshd_list_add (opts->env, sizeof opts->env, value))
            return 0;
        }
      else if (!strcasecmp (p, "tunnel"))
        {
          /* No tunnels here; only the form is looked at. */
          if (strcasecmp (value, "any") && (!*value || value[strspn (value, "0123456789")]))
            return 0;
        }
      else
        return 0;
    }
  return !opts->expiry || time (NULL) < opts->expiry;
}

/* Read exactly one physical authorized_keys record. An overlong or NUL-bearing
   record must not become an unrestricted key at the next fgets-sized chunk. */
static int
bsshd_read_authorized_key_line (FILE *file, char *line, size_t capacity)
{
  size_t used = 0;
  int ch, invalid = 0, seen = 0;
  while ((ch = fgetc (file)) != EOF)
    {
      seen = 1;
      if (ch == '\n') break;
      if (ch == 0 || used + 1 >= capacity) invalid = 1;
      else if (!invalid) line[used++] = (char)ch;
    }
  line[used] = '\0';
  if (ferror (file)) return -2;
  if (invalid) return -1;
  return seen;
}

static int
bsshd_authorized_key_match (const char *path, const char *peer, ssh_key offered,
                            bsshd_authz_options *out_opts)
{
  FILE *f = fopen (path, "r");
  if (!f)
    return 0;
  char line[8192];
  int matched = 0;
  int line_status;
  while ((line_status = bsshd_read_authorized_key_line (f, line, sizeof line)) != 0)
    {
      if (line_status == -2) break;
      if (line_status < 0) continue;
      char *p = line;
      char *options = NULL;
      char *type = NULL;
      char *b64 = NULL;
      enum ssh_keytypes_e kt = SSH_KEYTYPE_UNKNOWN;
      while ((type = bsshd_next_ak_token (&p)))
        {
          kt = ssh_key_type_from_name (type);
          if (kt != SSH_KEYTYPE_UNKNOWN)
            break;
          if (options)
            { type = NULL; break; }
          options = type;
        }
      if (!type || kt == SSH_KEYTYPE_UNKNOWN)
        continue;
      b64 = bsshd_next_ak_token (&p);
      if (!b64)
        continue;
      ssh_key ak = NULL;
      if (ssh_pki_import_pubkey_base64 (b64, kt, &ak) == SSH_OK && ak)
        {
          if (ssh_key_cmp (offered, ak, SSH_KEY_CMP_PUBLIC) == 0)
            {
              bsshd_authz_options tmp;
              bsshd_authz_options_clear (&tmp);
              if (bsshd_apply_authorized_key_options (options, peer, kt, &tmp))
                {
                  if (out_opts)
                    *out_opts = tmp;
                  matched = 1;
                }
            }
          ssh_key_free (ak);
        }
      if (matched)
        break;
    }
  fclose (f);
  return matched;
}

/* True when `path` is `dir` or a file inside it. Both are canonical. */
static int
bsshd_path_under (const char *path, const char *dir)
{
  size_t n;
  if (!path || !dir || !dir[0])
    return 0;
  n = strlen (dir);
  if (strncmp (path, dir, n) != 0)
    return 0;
  return path[n] == '\0' || path[n] == '/';
}

/* A file of lines such as /etc/passwd. An error on the way, of the disk or for
   want of memory, is told apart from its end, which fgetpwent() does not. */
struct bsshd_lines
{
  FILE *file;
  char *line;
  size_t size;
  int whole;                    /* it was read to its end */
};

/* The next line, without its newline; NULL when there is none. */
static char *
bsshd_line_next (struct bsshd_lines *in)
{
  errno = 0;
  ssize_t n = in->file ? getline (&in->line, &in->size, in->file) : -1;
  if (n < 0)
    {
      in->whole = in->file && feof (in->file) && !ferror (in->file) && errno != ENOMEM;
      return NULL;
    }
  if (strlen (in->line) != (size_t) n)
    return NULL;                /* NUL bytes: none of these files */
  in->line[strcspn (in->line, "\n")] = '\0';
  return in->line;
}

static int
bsshd_lines_end (struct bsshd_lines *in)
{
  free (in->line);
  if (in->file) fclose (in->file);
  return in->whole;
}

/* Cut LINE at its colons into N fields, the last one with the rest. */
static int
bsshd_fields (char *line, char **field, int n)
{
  int have = 0;
  while (have < n && line)
    {
      field[have++] = line;
      line = strchr (line, ':');
      if (line && have < n) *line++ = '\0';
    }
  return have;
}

/* Is TEXT the id NUMBER? The C library takes blanks and a + before it, too.
   -1: it is no clear number. */
static int
bsshd_is_id (const char *text, unsigned long number)
{
  char *end;
  text += strspn (text, " \t\n\v\f\r");
  text += *text == '+';
  if (*text < '0' || *text > '9')
    return -1;
  errno = 0;
  unsigned long value = strtoul (text, &end, 10);
  return *end || errno || value > UINT32_MAX ? -1 : value == number;
}

/* An empty line, or a comment. */
static int
bsshd_line_says_nothing (const char *line)
{
  line += strspn (line, " \t\r");
  return !*line || *line == '#';
}

/* Does a line of PATH begin with a +, which takes in accounts of NIS? Also 1
   when that cannot be told. */
static int
bsshd_names_nis (const char *path)
{
  struct bsshd_lines in = { .file = fopen (path, "re") };
  int found = 0;
  for (char *line; !found && (line = bsshd_line_next (&in)); )
    found = *line == '+';
  return !bsshd_lines_end (&in) || found;
}

/* Has the folder PATH an entry whose name ends in one of ENDS or, with OTHERS,
   is none of them? No folder has none; 1 also when that cannot be told. */
static int
bsshd_folder_has (const char *path, const char *const *ends, int others)
{
  DIR *folder = opendir (path);
  struct dirent *entry;
  int found = 0;
  if (!folder) return errno != ENOENT;
  while (!found && (errno = 0, entry = readdir (folder)))
    {
      size_t len = strlen (entry->d_name);
      int one = 0;
      if (!strcmp (entry->d_name, ".") || !strcmp (entry->d_name, "..")) continue;
      for (const char *const *end = ends; *end; end++)
        one |= others ? !strcmp (entry->d_name, *end)
                      : len >= strlen (*end) && !strcmp (entry->d_name + len - strlen (*end), *end);
      found = one != others;
    }
  if (!found) found = errno != 0;
  closedir (folder);
  return found;
}

/* Does systemd know accounts that /etc/passwd and /etc/group do not? They come
   from records in some folders, and from services. Those named here only have
   users of units and containers, with ids of their own, or pass on what the
   other places say; systemd-homed counts when it has a home. */
static int
bsshd_systemd_has_accounts (void)
{
  static const char *const folders[] = { "/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/local/lib/userdb", "/usr/lib/userdb" };
  static const char *const records[] = { ".user", ".group", ".membership", NULL };
  static const char *const harmless[] = { "io.systemd.DynamicUser", "io.systemd.Machine", "io.systemd.Multiplexer", "io.systemd.NameServiceSwitch", "io.systemd.DropIn", "io.systemd.Home", NULL };
  static const char *const identities[] = { ".identity", NULL }, *const homes[] = { ".home", ".homedir", NULL };
  struct stat st;
  for (size_t i = 0; i < sizeof folders / sizeof *folders; i++)
    if (bsshd_folder_has (folders[i], records, 0)) return 1;
  if (bsshd_folder_has ("/run/systemd/userdb", harmless, 1)) return 1;
  if (lstat ("/run/systemd/userdb/io.systemd.Home", &st) < 0) return errno != ENOENT;
  return bsshd_folder_has ("/var/lib/systemd/home", identities, 0) || bsshd_folder_has ("/home", homes, 0);
}

/* Are all accounts and groups in /etc/passwd and /etc/group? With LDAP, NIS or
   sssd in /etc/nsswitch.conf somebody may be in a group whom these files do
   not name. Without that file, or a line in it, only they are read. */
static int
bsshd_accounts_in_files (void)
{
  static const char *const about[] = { "passwd", "group", "initgroups", "passwd_compat", "group_compat" };
  struct bsshd_lines in = { .file = fopen ("/etc/nsswitch.conf", "re") };
  int known = 1, compat = 0, records = 0;
  if (!in.file) return errno == ENOENT;
  for (char *line; known && (line = bsshd_line_next (&in)); )
    {
      line[strcspn (line, "#")] = '\0';
      char *name = line + strspn (line, " \t"), *colon = strchr (name, ':'), *save;
      size_t len = strcspn (name, ": \t");
      int wanted = 0;
      for (size_t i = 0; colon && i < sizeof about / sizeof *about; i++)
        wanted |= strlen (about[i]) == len && !strncmp (name, about[i], len);
      /* What stands in [] says what to do after a source, and is none. */
      for (char *p = colon; wanted && (p = strchr (p, '[')); )
        while (*p && *p != ']') *p++ = ' ';
      for (char *source = wanted ? strtok_r (colon + 1, " \t\r]", &save) : NULL; source;
           source = strtok_r (NULL, " \t\r]", &save))
        {
          if (!strcmp (source, "compat")) compat = 1;
          else if (!strcmp (source, "systemd")) records = 1;
          else if (strcmp (source, "files")) known = 0;
        }
    }
  return bsshd_lines_end (&in) && known && !(compat && (bsshd_names_nis ("/etc/passwd") || bsshd_names_nis ("/etc/group")))
         && !(records && bsshd_systemd_has_accounts ());
}

/* Is GID the group of UID alone? Debian gives each account a group of its own,
   and with it a umask that lets the group write. All that have it, as their
   own or in its list, are this user, and there has to be one. A name in the
   list without an account, a line without a clear number, or a group without a
   line, is not known to be, and nothing is when the files cannot be read to their end or are not all. */
static int
bsshd_group_is_own (gid_t gid, uid_t uid)
{
  int found = 0, named = 0, others = 0;
  char *field[5];
  if (!bsshd_accounts_in_files ()) return 0;
  struct bsshd_lines accounts = { .file = fopen ("/etc/passwd", "re") };
  for (char *line; !others && (line = bsshd_line_next (&accounts)); )
    {
      if (bsshd_line_says_nothing (line)) continue;
      int its = bsshd_fields (line, field, 5) >= 4 ? bsshd_is_id (field[3], gid) : -1;
      if (!its) continue;
      found = 1;
      others = its < 0 || bsshd_is_id (field[2], uid) != 1;
    }
  others |= !bsshd_lines_end (&accounts);
  if (others) return 0;
  struct bsshd_lines groups = { .file = fopen ("/etc/group", "re") };
  for (char *line; !others && (line = bsshd_line_next (&groups)); )
    {
      if (bsshd_line_says_nothing (line)) continue;
      int have = bsshd_fields (line, field, 4), its = have >= 3 ? bsshd_is_id (field[2], gid) : -1;
      char *save;
      if (!its) continue;
      named = 1;
      others = its < 0;
      for (char *name = have == 4 ? strtok_r (field[3], ", \t\r", &save) : NULL; name && !others;
           name = strtok_r (NULL, ", \t\r", &save))
        {
          bc_user_info member;
          found = 1;
          others = bc_lookup_user_by_name (name, &member) < 0 || member.uid != uid;
        }
    }
  others |= !bsshd_lines_end (&groups);
  return named && found && !others;
}

/* Does the ACL of PATH let a named user or a named group write? 1 also when it
   cannot be read. What it gives them ends at its mask, which the mode has as
   the bits of the group: only with S_IWGRP is there something to ask. */
static int
bsshd_acl_writes (const char *path)
{
  struct { uint16_t tag, perm; uint32_t id; } entry;    /* little endian */
  enum { VERSION = 2, NAMED_USER = 2, NAMED_GROUP = 8, WRITE = 2 };
  unsigned char acl[4096];
  uint32_t version;
  ssize_t n = getxattr (path, "system.posix_acl_access", acl, sizeof acl);
  if (n < 0)
    return errno != ENODATA && errno != ENOTSUP;
  memcpy (&version, acl, sizeof version);
  if (n < (ssize_t) sizeof version || (n - sizeof version) % sizeof entry || le32toh (version) != VERSION)
    return 1;
  for (size_t at = sizeof version; at < (size_t) n; at += sizeof entry)
    {
      memcpy (&entry, acl + at, sizeof entry);
      if (le16toh (entry.tag) & (NAMED_USER | NAMED_GROUP) && le16toh (entry.perm) & WRITE)
        return 1;
    }
  return 0;
}

/* May somebody else than UID write to PATH, whose state is ST? */
static int
bsshd_others_write (const char *path, const struct stat *st, uid_t uid)
{
  return st->st_mode & S_IWOTH
         || (st->st_mode & S_IWGRP
             && (bsshd_acl_writes (path) || !bsshd_group_is_own (st->st_gid, uid)));
}

/* OpenSSH StrictModes. The key file is a regular file, not group or world
   writable (a group that only the user is in does not count), owned by the
   user or (only when it lives under that user's home) by root. Each directory from the file up through the home, or through /
   when the file is outside the home, is owned by the user or root and is not
   group or world writable. Outside the home a sticky directory such as /tmp
   may be writable by others. */
static int
bsshd_strictmodes_ok (const char *path, uid_t uid, const char *home)
{
  struct stat st;
  char canon[PATH_MAX];
  char home_canon[PATH_MAX];
  int have_home = 0;

  if (!path || stat (path, &st) < 0 || !S_ISREG (st.st_mode))
    return 0;
  if (bsshd_others_write (path, &st, uid))
    return 0;
  if (realpath (path, canon) == NULL)
    return 0;
  if (home && home[0] && realpath (home, home_canon) != NULL)
    have_home = 1;
  if (st.st_uid != uid &&
      !(st.st_uid == 0 && have_home && bsshd_path_under (canon, home_canon)))
    return 0;

  for (;;)
    {
      char *slash = strrchr (canon, '/');
      const char *dir;
      int writable, sticky;
      if (!slash)
        break;
      if (slash == canon)
        canon[1] = '\0';
      else
        *slash = '\0';
      dir = canon[0] ? canon : "/";
      if (stat (dir, &st) < 0 || !S_ISDIR (st.st_mode))
        return 0;
      writable = bsshd_others_write (dir, &st, uid);
      sticky = (st.st_mode & S_ISVTX) != 0
               && !(have_home && bsshd_path_under (dir, home_canon));
      if ((st.st_uid != uid && st.st_uid != 0) || (writable && !sticky))
        return 0;
      if (have_home && strcmp (dir, home_canon) == 0)
        break;
      if (dir[0] == '/' && dir[1] == '\0')
        break;
    }
  return 1;
}

static int
bsshd_auth_pubkey_allowed (const bsshd_target_user *target, const char *user,
                           const char *peer, ssh_key pubkey,
                           bsshd_authz_options *opts)
{
  bc_user_info info;
  const char *authfile;
  const char *home;
  char path[PATH_MAX];
  int have_user = 0;

  if (target && target->enabled && strcmp (user ? user : "", target->user.name) != 0)
    return 0;
  if (target && target->enabled)
    {
      info = target->user;
      have_user = 1;
    }
  else if (user && *user && bc_lookup_user (user, &info) == 0)
    have_user = 1;
  /* An unknown account has no key file. Falling back to the daemon's HOME
     would let one user's keys authenticate a different name. */
  if (!have_user)
    return 0;

  home = info.home[0] ? info.home : NULL;
  authfile = getenv ("BASHSSHD_AUTHORIZED_KEYS");
  if (!authfile || !*authfile)
    {
      if (!home)
        home = getenv ("HOME");
      if (!home || !*home)
        return 0;
      snprintf (path, sizeof path, "%s/.ssh/authorized_keys", home);
      authfile = path;
    }
  else if (authfile[0] != '/')
    {
      if (!home)
        home = getenv ("HOME");
      if (!home || !*home)
        return 0;
      if (authfile[0] == '~' && authfile[1] == '/')
        snprintf (path, sizeof path, "%s/%s", home, authfile + 2);
      else
        snprintf (path, sizeof path, "%s/%s", home, authfile);
      authfile = path;
    }
  if (!bsshd_strictmodes_ok (authfile, info.uid, info.home))
    return 0;
  return bsshd_authorized_key_match (authfile, peer, pubkey, opts);
}

/* Read USER's line of the shadow file into LINE and cut it into its nine
   fields. Return 0, or -1 when there is none or it cannot be read. */
static int
bsshd_shadow_line (const char *user, char *line, size_t size, char *field[9])
{
  const char *path = getenv ("PHCLIB_SHADOW");
  size_t n = strlen (user);
  int rc = -1;
  FILE *f = fopen (path && *path ? path : "/etc/shadow", "re");
  if (!f)
    return -1;
  while (rc < 0 && fgets (line, (int) size, f))
    if (!strncmp (line, user, n) && line[n] == ':')
      {
        char *p = line;
        line[strcspn (line, "\n")] = '\0';
        for (int i = 0; i < 9; i++)
          field[i] = p ? strsep (&p, ":") : "";
        rc = 0;
      }
  fclose (f);
  return rc;
}

static int
bsshd_shadow_phc (const char *user, char *out, size_t outsz)
{
  char line[8192], *field[9];
  if (bsshd_shadow_line (user, line, sizeof line, field) < 0)
    return -1;
  const char *phc = field[1];
  if (phc[0] == '!' || phc[0] == '*' || phc[0] == '\0' || strlen (phc) >= outsz)
    return -1;
  snprintf (out, outsz, "%s", phc);
  return 0;
}

/* Is there a reason why this account may not log in at all, also with the
   right key? It is locked when its password was made useless with a ! before
   it, as passwd -l and usermod -L do. A ! alone is an account that never had
   a password, whose owner has a key instead. */
static const char *
bsshd_account_closed (const bc_user_info *user)
{
  char line[8192], *field[9], *end;
  struct stat st;
  const char *shell = user->shell[0] ? user->shell : "/bin/sh";
  if (stat (shell, &st) < 0 || !S_ISREG (st.st_mode) || !(st.st_mode & 0111))
    return "its shell is no program";
  if (bsshd_shadow_line (user->name, line, sizeof line, field) < 0)
    return NULL;
  if (field[1][0] == '!' && field[1][strspn (field[1], "!")])
    return "the account is locked";
  long day = strtol (field[7], &end, 10);
  if (end != field[7] && !*end && day >= 0 && day < (long) (time (NULL) / 86400))
    return "the account has expired";
  return NULL;
}

/* The file that closes the system to all but root, or NULL. */
static FILE *
bsshd_nologin_file (const bc_user_info *user)
{
  FILE *f = NULL;
  if (user->uid != 0 && !(f = fopen ("/etc/nologin", "re")))
    f = fopen ("/run/nologin", "re");
  return f;
}

static int
bsshd_parse_auth_methods (const char *s, int *out)
{
  if (!s || !*s || !out)
    return -1;
  int methods = 0;
  char buf[128];
  snprintf (buf, sizeof buf, "%s", s);
  char *save = NULL;
  for (char *tok = strtok_r (buf, ",", &save); tok; tok = strtok_r (NULL, ",", &save))
    {
      while (*tok == ' ' || *tok == '\t') tok++;
      char *end = tok + strlen (tok);
      while (end > tok && (end[-1] == ' ' || end[-1] == '\t')) *--end = '\0';
      if (!strcmp (tok, "publickey"))
        methods |= BSSHD_AUTH_PUBLICKEY;
      else if (!strcmp (tok, "password"))
        methods |= BSSHD_AUTH_PASSWORD;
      else
        return -1;
    }
  if (!methods)
    return -1;
  *out = methods;
  return 0;
}

static int
bsshd_fill_target_user (const char *user, bsshd_target_user *target)
{
  if (!user || !*user || !target)
    return -1;
  memset (target, 0, sizeof *target);
  if (bc_lookup_user (user, &target->user) < 0)
    return -1;
  target->groups[target->ngroups++] = target->user.gid;
  int supp = 0;
  bc_load_supplementary_groups (target->user.name,
                                target->groups + target->ngroups,
                                &supp, BC_PD_GROUPS_MAX);
  target->ngroups += supp;
  target->enabled = 1;
  return 0;
}

static int
bsshd_auth_password_allowed (const bsshd_target_user *target, const char *user,
                             const char *password)
{
  if (!user || !*user || !password)
    return 0;
  if (target && target->enabled && strcmp (user, target->user.name) != 0)
    return 0;

  size_t plen = strlen (password);
  if (plen > BSSHD_AUTH_MAX_SECRET)
    return 0;

  char phc[1024];
  if (bsshd_shadow_phc (user, phc, sizeof phc) < 0)
    return 0;

  int afd = open (BSSHD_AUTH_DEV, O_RDWR);
  if (afd < 0)
    return 0;
  struct bsshd_auth_handle h;
  memset (&h, 0, sizeof h);
  if (ioctl (afd, BSSHD_AUTH_IOC_NEW_SECRET, &h) < 0)
    { close (afd); return 0; }
  struct bsshd_auth_secret_write w;
  memset (&w, 0, sizeof w);
  w.id = h.id;
  w.len = (unsigned int) plen;
  w.user_ptr = (unsigned long long) (uintptr_t) password;
  if (ioctl (afd, BSSHD_AUTH_IOC_WRITE_SECRET, &w) < 0 ||
      ioctl (afd, BSSHD_AUTH_IOC_SEAL_SECRET, &h) < 0)
    {
      ioctl (afd, BSSHD_AUTH_IOC_CLEAR_SECRET, &h);
      close (afd);
      return 0;
    }

  struct bsshd_child_guard guard;
  bsshd_child_guard_begin (&guard);
  pid_t pid = fork ();
  if (pid < 0)
    {
      bsshd_child_guard_parent_end (&guard);
      ioctl (afd, BSSHD_AUTH_IOC_CLEAR_SECRET, &h);
      close (afd);
      return 0;
    }
  if (pid == 0)
    {
      bsshd_child_guard_child_end (&guard);
      char fd_s[32], handle_s[32];
      snprintf (fd_s, sizeof fd_s, "%d", afd);
      snprintf (handle_s, sizeof handle_s, "%u", h.id);
      char self[512];
      ssize_t n = readlink ("/proc/self/exe", self, sizeof self - 1);
      if (n > 0)
        {
          self[n] = '\0';
          execl (self, self, "-c", "auth verify-login \"$1\" \"$2\" \"$3\" \"$4\" TOKEN >/dev/null",
                 "sshd-auth", fd_s, handle_s, user, phc, (char *) 0);
        }
      execl ("/bin/bash", "bash", "-c", "auth verify-login \"$1\" \"$2\" \"$3\" \"$4\" TOKEN >/dev/null",
             "sshd-auth", fd_s, handle_s, user, phc, (char *) 0);
      execl ("/bin/sh", "sh", "-c", "auth verify-login \"$1\" \"$2\" \"$3\" \"$4\" TOKEN >/dev/null",
             "sshd-auth", fd_s, handle_s, user, phc, (char *) 0);
      _exit (127);
    }
  bsshd_child_guard_parent_end (&guard);
  int st = 0;
  pid_t waited;
  do
    waited = waitpid (pid, &st, 0);
  while (waited < 0 && errno == EINTR);
  ioctl (afd, BSSHD_AUTH_IOC_CLEAR_SECRET, &h);
  close (afd);
  memset (phc, 0, sizeof phc);
  /* A missing/error wait supplies no verifier result. In particular ECHILD
     must not interpret the initial zero status as successful authentication. */
  return waited == pid && WIFEXITED (st) && WEXITSTATUS (st) == 0;
}

/* Apply root policy before replying SSH authentication success, including
 * Match overrides. A later channel denial is not authentication refusal. */
static int
bsshd_root_auth_allowed (const bsshd_target_user *target, const char *user,
                         const char *peer, int password)
{
  bsshd_target_user found;
  int root = g_permit_root, tty = g_permit_tty, forwarding = 0, agent = 0;
  if (!target || !target->enabled)
    {
      if (bsshd_fill_target_user (user, &found) < 0) return 0;
      target = &found;
    }
  if (!user || strcmp (target->user.name, user)) return 0;
  bsshd_match_apply (peer, user, &root, &tty, &forwarding, &agent);
  return target->user.uid != 0 || (root != 0 && !(root == 2 && password));
}

static int
bsshd_v2_child_guard_begin (struct bsshd_child_guard *guard)
{
  struct sigaction action;
  sigset_t blocked;
  int saved;
  memset (&action, 0, sizeof action);
  action.sa_handler = SIG_DFL;
  if (sigemptyset (&action.sa_mask) || sigemptyset (&blocked) ||
      sigaddset (&blocked, SIGCHLD) ||
      sigprocmask (SIG_BLOCK, &blocked, &guard->old_mask)) return -1;
  if (!sigaction (SIGCHLD, &action, &guard->old_action)) return 0;
  saved = errno;
  (void)sigprocmask (SIG_SETMASK, &guard->old_mask, NULL);
  errno = saved;
  return -1;
}

/* A stalled parent cannot leave the designated connection child blocked
 * indefinitely. The kernel still enforces the independently issued deadline. */
static int
bsshd_v2_wait_gate (int fd)
{
  struct timespec now;
  struct pollfd watch = {fd, POLLIN, 0};
  int64_t deadline, remaining;
  unsigned char byte = 0;
  ssize_t n;
  int ready;
  if (clock_gettime (CLOCK_BOOTTIME, &now)) return -1;
  deadline = (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000 + 5000;
  for (;;)
    {
      if (clock_gettime (CLOCK_BOOTTIME, &now)) return -1;
      remaining = deadline - ((int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000);
      if (remaining <= 0) { errno = ETIMEDOUT; return -1; }
      ready = poll (&watch, 1, (int)remaining);
      if (ready < 0 && errno == EINTR) continue;
      if (ready <= 0 || !(watch.revents & POLLIN)) return -1;
      n = recv (fd, &byte, 1, MSG_DONTWAIT);
      if (n < 0 && errno == EINTR) continue;
      return n == 1 && byte == 'Y' ? 0 : -1;
    }
}

static int
bsshd_auth_password_v2 (ssh_session session, ssh_message message, const bsshd_target_user *target,
                        const char *user, const char *password,
                        bsshd_target_user *verified_target)
{
#if defined(SYS_pidfd_open) && defined(SYS_pidfd_send_signal)
  struct bashos_auth_v2_identity identity;
  bsshd_target_user found;
  struct bsshd_child_guard guard;
  int fd, gate[2], pidfd, status = 0;
  pid_t pid, waited;
  unsigned char go = 'N';
  ssize_t n;
  if (!user || !password || !verified_target || strlen (password) > BSSHD_AUTH_MAX_SECRET)
    return 0;
  if (target && target->enabled)
    {
      if (strcmp (target->user.name, user)) return 0;
      found = *target;
    }
  else if (bsshd_fill_target_user (user, &found) < 0) return 0;
  if (bashos_v2_identity (&identity, BASHOS_AUTH_V2_SSH, found.user.uid,
                          found.user.gid, user, g_authority_v2_encoding)) return 0;
  fd = bashos_v2_open (g_authority_v2_qualification);
  if (fd < 0) { bashos_v2_wipe (&identity, sizeof identity); return 0; }
  if (bashos_v2_verify_password (fd, (const unsigned char *)password, strlen (password), &identity))
    { close (fd); bashos_v2_wipe (&identity, sizeof identity); return 0; }
  if (socketpair (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, gate))
    { close (fd); bashos_v2_wipe (&identity, sizeof identity); return 0; }
  if (bsshd_v2_child_guard_begin (&guard))
    {
      close (gate[0]); close (gate[1]); close (fd);
      bashos_v2_wipe (&identity, sizeof identity);
      return 0;
    }
  pid = fork ();
  if (pid < 0)
    {
      bsshd_child_guard_parent_end (&guard);
      close (gate[0]); close (gate[1]); close (fd);
      bashos_v2_wipe (&identity, sizeof identity);
      return 0;
    }
  if (!pid)
    {
      if (sigprocmask (SIG_SETMASK, &guard.old_mask, NULL)) _exit (126);
      close (gate[0]);
      int gate_ok = !bsshd_v2_wait_gate (gate[1]);
      close (gate[1]);
      if (!gate_ok || bashos_v2_consume (fd, &identity))
        { close (fd); bashos_v2_wipe (&identity, sizeof identity); _exit (126); }
      close (fd); bashos_v2_wipe (&identity, sizeof identity);
      *verified_target = found;
      /* Only this kernel-designated, proof-consuming connection child may
       * return to the native SSH state machine and acknowledge authentication.
       * Its outer per-connection path always exits, never returns to Bash. */
      return 1;
    }
  close (gate[1]);
  pidfd = (int)syscall (SYS_pidfd_open, pid, 0);
  if (pidfd >= 0 && !bashos_v2_delegate_ssh (fd, pid)) go = 'Y';
  do { n = send (gate[0], &go, 1, MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
  close (gate[0]); close (fd);
  bashos_v2_wipe (&identity, sizeof identity);
  /* ssh_message_free burns its password allocation. This parent never returns
   * to the message loop; do not retain its COW copy for the session lifetime. */
  ssh_message_free (message);
  /* The original connection actor has no redemption rights. Release its
   * network fd and reap the one designated child under the owned-child guard.
   * Child status is lifetime/status reporting, never authentication evidence. */
  /* There are no admitted channels at this pre-auth point. Freeing this
   * parent's session closes only its socket fd; the child's copy stays live. */
  ssh_free (session);
  alarm (0);
  do { waited = waitpid (pid, &status, 0); } while (waited < 0 && errno == EINTR);
  if (waited != pid && pidfd >= 0)
    {
      (void)syscall (SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0);
      do { waited = waitpid (pid, &status, 0); } while (waited < 0 && errno == EINTR);
      status = 126 << 8;
    }
  if (pidfd >= 0) close (pidfd);
  bsshd_child_guard_parent_end (&guard);
  if (n != 1 || go != 'Y' || waited != pid) _exit (126);
  _exit (WIFEXITED (status) ? WEXITSTATUS (status) :
         WIFSIGNALED (status) ? 128 + WTERMSIG (status) : 126);
#else
  (void)session; (void)message; (void)target; (void)user; (void)password; (void)verified_target;
  return 0;
#endif
}

/* F06 item 6a: LoginGraceTime. A SIGALRM in the per-connection child means the
   pre-auth phase outran the grace window — exit immediately (the parent reaps
   it like any other failed session). Cancelled with alarm(0) once auth lands. */
static void
bsshd_login_grace_alarm (int sig)
{
  (void) sig;
  _exit (1);
}

/* F06 item 6a: send the pre-auth Banner (if configured) over the session. The
   file is read each connection so an operator edit takes effect on reload.
   Best-effort: a missing/oversized file is silently skipped (parity with
   OpenSSH, which logs but does not refuse to serve). */
static void
bsshd_send_text (ssh_session session, FILE *f)
{
  char buf[4096];
  size_t n = fread (buf, 1, sizeof buf - 1, f);
  buf[n] = '\0';
  ssh_string s = n ? ssh_string_from_char (buf) : NULL;
  if (s)
    {
      ssh_send_issue_banner (session, s);
      ssh_string_free (s);
    }
}

static void
bsshd_send_banner (ssh_session session)
{
  FILE *f = g_banner_path[0] ? fopen (g_banner_path, "re") : NULL;
  if (!f)
    return;
  bsshd_send_text (session, f);
  fclose (f);
}

/* Whoever has shown to be USER is let in, unless the account or the system is
   closed. */
static int
bsshd_account_open (ssh_session session, const char *user, const char *peer)
{
  bc_user_info info;
  const char *why;
  FILE *f = NULL;
  if (!user || bc_lookup_user (user, &info) < 0)
    return 0;
  if (!(why = bsshd_account_closed (&info)) && (f = bsshd_nologin_file (&info)))
    {
      why = "the system is closed (nologin)";
      bsshd_send_text (session, f);
      fclose (f);
    }
  if (why)
    fprintf (stderr, "sshd: refused %s from %s: %s\n", user, peer && *peer ? peer : "?", why);
  return !why;
}

static int
bsshd_encrypted_auth (ssh_session session, const bsshd_target_user *target,
                      int auth_methods, const char *peer,
                      char *authed_user, size_t authed_user_sz,
                      bsshd_authz_options *authz, int *authed_by_password,
                      bsshd_target_user *verified_v2_target)
{
  int ssh_methods = 0;
  long tries = 0, asked = 0;
  char *first_user = NULL;
  bsshd_route_latch ();
  if (auth_methods & BSSHD_AUTH_PUBLICKEY)
    ssh_methods |= SSH_AUTH_METHOD_PUBLICKEY;
  if (auth_methods & BSSHD_AUTH_PASSWORD)
    ssh_methods |= SSH_AUTH_METHOD_PASSWORD;
  if (!ssh_methods)
    ssh_methods = SSH_AUTH_METHOD_PUBLICKEY;
  ssh_set_auth_methods (session, ssh_methods);
  if (authz)
    bsshd_authz_options_clear (authz);
  if (authed_by_password)
    *authed_by_password = 0;
  if (verified_v2_target)
    memset (verified_v2_target, 0, sizeof *verified_v2_target);
  bsshd_send_banner (session);
  for (;;)
    {
      ssh_message msg = ssh_message_get (session);
      if (!msg)
        return -1;
      int ok = 0;
      if (ssh_message_type (msg) == SSH_REQUEST_AUTH)
        {
          /* One connection is for one account, as in OpenSSH: what is counted
             for one must not be taken back by the login of another. */
          const char *user = ssh_message_auth_user (msg);
          if (!first_user)
            first_user = strdup (user ? user : "");
          if (!first_user || strcmp (first_user, user ? user : ""))
            {
              if (!tries) bsshd_tell (first_user, 0);
              ssh_session_set_disconnect_message (session, "Change of username is not allowed");
              ssh_message_free (msg);
              return -1;
            }
        }
      /* The initial method-discovery request carries no credential. Advertise
         the configured methods without spending a password/key failure. */
      if (ssh_message_type (msg) == SSH_REQUEST_AUTH &&
          ssh_message_subtype (msg) == SSH_AUTH_METHOD_NONE && !asked++)
        {
          ssh_message_auth_set_methods (msg, ssh_methods);
          ssh_message_reply_default (msg);
          ssh_message_free (msg);
          continue;
        }
      if (ssh_message_type (msg) == SSH_REQUEST_AUTH
          && ssh_message_subtype (msg) == SSH_AUTH_METHOD_PUBLICKEY
          && (auth_methods & BSSHD_AUTH_PUBLICKEY))
        {
          const char *user = ssh_message_auth_user (msg);
          ssh_key pubkey = ssh_message_auth_pubkey (msg);
          int state = ssh_message_auth_publickey_state (msg);
          bsshd_authz_options candidate;
          bsshd_authz_options_clear (&candidate);
          ok = pubkey && bsshd_auth_pubkey_allowed (target, user, peer,
                                                    pubkey, &candidate);
          if (ok && !bsshd_root_auth_allowed (target, user, peer, 0)) ok = 0;
          if (ok && state == SSH_PUBLICKEY_STATE_NONE)
            {
              ssh_message_auth_reply_pk_ok_simple (msg);
              ssh_message_free (msg);
              continue;
            }
          if (ok && state == SSH_PUBLICKEY_STATE_VALID
              && bsshd_account_open (session, user, peer))
            {
              if (authed_user && authed_user_sz)
                snprintf (authed_user, authed_user_sz, "%s", user ? user : "");
              if (authz)
                *authz = candidate;
              /* auth-event log line (one per authenticated connection) —
                 counted by the F06 ControlMaster single-auth proof test. */
              fprintf (stderr, "sshd: accepted publickey for %s from %s\n",
                       user && *user ? user : "?",
                       peer && *peer ? peer : "?");
              bsshd_tell (user, 1);
              ssh_message_auth_reply_success (msg, 0);
              ssh_message_free (msg);
	      return 0;
	    }
	}
      else if (ssh_message_type (msg) == SSH_REQUEST_AUTH
               && ssh_message_subtype (msg) == SSH_AUTH_METHOD_PASSWORD
               && (auth_methods & BSSHD_AUTH_PASSWORD))
        {
          const char *user = ssh_message_auth_user (msg);
          const char *password = ssh_message_auth_password (msg);
          ok = bsshd_root_auth_allowed (target, user, peer, 1) &&
               (g_authority_v2_encoding ?
                bsshd_auth_password_v2 (session, msg, target, user, password, verified_v2_target) :
                bsshd_auth_password_allowed (target, user, password)) &&
               bsshd_account_open (session, user, peer);
          if (ok)
            {
              if (authed_user && authed_user_sz)
                snprintf (authed_user, authed_user_sz, "%s", user ? user : "");
              if (authed_by_password)
                *authed_by_password = 1;
              fprintf (stderr, "sshd: accepted password for %s from %s\n",
                       user && *user ? user : "?",
                       peer && *peer ? peer : "?");
              bsshd_tell (user, 1);
              ssh_message_auth_reply_success (msg, 0);
              ssh_message_free (msg);
              return 0;
            }
        }
      /* Every refused request counts, also of a method that is not offered,
         but not the first question which methods there are. */
      if (ssh_message_type (msg) == SSH_REQUEST_AUTH && !tries++)
        bsshd_tell (first_user, 0);
      if (tries >= g_max_auth_tries)
        {
          ssh_session_set_disconnect_message (session, "Too many authentication failures");
          ssh_message_free (msg);
          return -1;
        }
      ssh_message_auth_set_methods (msg, ssh_methods);
      ssh_message_reply_default (msg);
      ssh_message_free (msg);
    }
}

/* Everything one connection carries. Each channel is a link: a session that is
   being set up, a command, a terminal, or a forwarded connection. All of them
   are served by one loop (bsshd_serve) that never waits for a single one: every
   descriptor is non-blocking, and what one side cannot take yet stays in the
   link's own buffers. So a client can run several commands at once, and one that
   writes much, or reads nothing, does not hold up the others. */
#define BSSHD_MAX_RFWD 256             /* sockets: most forwards need two */
#define BSSHD_MAX_RELAY 64
#define BSSHD_MAX_LINK 128              /* also commands that run on after their client has gone */
#define BSSHD_LINK_ROOM 65536

typedef struct { int fd; char *addr; int port; } bsshd_rfwd;

enum { LINK_SETUP, LINK_COMMAND, LINK_PTY, LINK_RELAY };

typedef struct {
  int kind;
  ssh_channel ch;                       /* NULL once the client has closed it */
  int dead;                             /* nothing more to do: to be removed */
  int opening;                          /* opened from here, the client has not answered: 1 forward, 2 agent */
  ssh_message asked;                    /* direct-tcpip: answered when the connection is there */
  struct addrinfo *ways, *way;          /* the addresses to try, and the one being tried */
  int fd;                               /* socket or terminal: one descriptor for both directions */
  int in, out[2];                       /* for the client's data; stdout and stderr. -1: ended */
  char held[BSSHD_LINK_ROOM];           /* from the client, not taken yet */
  size_t held_at, held_n;
  char back[2][BSSHD_LINK_ROOM];        /* for the client, no room in its window yet */
  size_t back_at[2], back_n[2];
  int client_done, eof_sent;
  pid_t pid;
  int pidfd, exited, status, hung_up;
  bsshd_pty_owner owner;
  int pty, rows, cols;
  char term[128];                       /* TERM of the client, with a terminal */
  char *env_name[BSSHD_MAX_SESSENV], *env_value[BSSHD_MAX_SESSENV];
  int n_env;
  struct ssh_channel_callbacks_struct callbacks;
  bsshd_agent_req_state agent;
  int agent_fd;                         /* the socket the command finds its agent at */
  char agent_dir[64], agent_path[108];
} bsshd_link;

static bsshd_rfwd g_rfwd[BSSHD_MAX_RFWD];
static int g_n_rfwd;
static bsshd_link *g_link[BSSHD_MAX_LINK];
static int g_n_link;
static int g_fwd_allowed;
static const char *g_fwd_open = "", *g_fwd_listen = "";  /* and only these */
static uid_t g_fwd_uid;                /* whose connection it is */

static void
bsshd_nonblocking (int fd)
{
  int flags = fcntl (fd, F_GETFL, 0);
  if (flags >= 0)
    fcntl (fd, F_SETFL, flags | O_NONBLOCK);
}

static bsshd_link *
bsshd_link_new (int kind, ssh_channel ch)
{
  bsshd_link *l = g_n_link < BSSHD_MAX_LINK ? calloc (1, sizeof *l) : NULL;
  if (!l)
    return NULL;
  l->kind = kind;
  l->ch = ch;
  l->fd = l->in = l->out[0] = l->out[1] = l->pidfd = l->agent_fd = -1;
  l->rows = 24;
  l->cols = 80;
  g_link[g_n_link++] = l;
  return l;
}

static int
bsshd_link_count (int relays)
{
  int n = 0;
  for (int i = 0; i < g_n_link; i++)
    n += relays ? g_link[i]->kind == LINK_RELAY : g_link[i]->kind != LINK_RELAY && g_link[i]->ch;
  return n;
}

static bsshd_link *
bsshd_link_of (ssh_channel ch)
{
  for (int i = 0; ch && i < g_n_link; i++)
    if (g_link[i]->ch == ch)
      return g_link[i];
  return NULL;
}

/* FD carries both directions of L. */
static void
bsshd_link_use (bsshd_link *l, int fd)
{
  bsshd_nonblocking (fd);
  l->fd = l->in = l->out[0] = fd;
}

static void
bsshd_link_close (bsshd_link *l, int *end)
{
  if (*end >= 0 && *end != l->fd)
    close (*end);
  *end = -1;
}

/* No more of the client's data goes to the other side. */
static void
bsshd_link_end_in (bsshd_link *l)
{
  if (l->kind == LINK_RELAY && l->in >= 0)
    shutdown (l->in, SHUT_WR);
  bsshd_link_close (l, &l->in);
  l->held_n = 0;
}

static void
bsshd_link_hang_up (bsshd_link *l)
{
  if (l->kind == LINK_PTY && !l->hung_up && !l->exited)
    kill (l->pid, SIGHUP);
  l->hung_up = 1;
}

/* Nobody at the client takes what L still has to say. */
static void
bsshd_link_end_out (bsshd_link *l)
{
  for (int e = 0; e < 2; e++)
    {
      bsshd_link_close (l, &l->out[e]);
      l->back_n[e] = 0;
    }
}

/* The client has closed the channel. What it had sent still goes over. */
static void
bsshd_link_leave (bsshd_link *l)
{
  if (l->ch)
    ssh_channel_free (l->ch);
  l->ch = NULL;
  l->client_done = 1;
  bsshd_link_end_out (l);
  bsshd_link_hang_up (l);
  if (l->kind == LINK_PTY && l->fd >= 0)
    {   /* nothing can wait for this terminal any longer */
      bsshd_pty_restore (&l->owner);
      close (l->fd);
      l->fd = l->in = -1;
      l->held_n = 0;
    }
}

/* Give back all that L holds. A process that still runs is waited for when WAIT is set. */
static void
bsshd_link_free (bsshd_link *l, int wait)
{
  if (l->asked)
    ssh_message_free (l->asked);
  if (l->ways)
    freeaddrinfo (l->ways);
  bsshd_link_close (l, &l->in);
  bsshd_link_close (l, &l->out[0]);
  bsshd_link_close (l, &l->out[1]);
  if (wait && l->pid > 0 && !l->exited)
    {
      bsshd_link_hang_up (l);
      while (waitpid (l->pid, &l->status, 0) < 0 && errno == EINTR)
        ;
    }
  bsshd_pty_restore (&l->owner);
  if (l->fd >= 0)
    close (l->fd);
  if (l->pidfd >= 0)
    close (l->pidfd);
  if (l->agent_fd >= 0)
    bsshd_cleanup_agent_listener (l->agent_fd, l->agent_path, l->agent_dir);
  if (l->ch)
    ssh_channel_free (l->ch);           /* closes it as well */
  for (int i = 0; i < l->n_env; i++)
    {
      free (l->env_name[i]);
      free (l->env_value[i]);
    }
  free (l);
}

static void
bsshd_link_env (bsshd_link *l, const char *name, const char *value)
{
  char *n = name ? strdup (name) : NULL, *v = strdup (value ? value : "");
  if (!n || !v || l->n_env == BSSHD_MAX_SESSENV)
    {
      free (n);
      free (v);
      return;
    }
  l->env_name[l->n_env] = n;
  l->env_value[l->n_env++] = v;
}

/* ---- connections that are forwarded ---- */

/* Try the addresses of L from the next one on. 0: under way or there. */
static int
bsshd_link_connect (bsshd_link *l)
{
  for (; l->way; l->way = l->way->ai_next)
    {
      int fd = socket (l->way->ai_family, l->way->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, l->way->ai_protocol);
      if (fd < 0)
        continue;
      if (connect (fd, l->way->ai_addr, l->way->ai_addrlen) == 0 || errno == EINPROGRESS)
        {
          l->fd = fd;
          return 0;
        }
      close (fd);
    }
  return -1;
}

/* A direct-tcpip link whose connection is on its way: answer the client once that is decided. */
static int
bsshd_link_connected (bsshd_link *l)
{
  struct pollfd ready = { l->fd, POLLOUT, 0 };
  int error = 0;
  socklen_t size = sizeof error;

  if (poll (&ready, 1, 0) <= 0)
    return 0;
  if (getsockopt (l->fd, SOL_SOCKET, SO_ERROR, &error, &size) < 0)
    error = errno;
  if (error)
    {
      close (l->fd);
      l->fd = -1;
      l->way = l->way->ai_next;
      if (bsshd_link_connect (l) == 0)
        return 1;
      ssh_message_reply_default (l->asked);
      l->dead = 1;
    }
  else
    {
      l->ch = ssh_message_channel_request_open_reply_accept (l->asked);
      if (l->ch)
        bsshd_link_use (l, l->fd);
      else
        l->dead = 1;
    }
  ssh_message_free (l->asked);
  l->asked = NULL;
  return 1;
}

/* Ask the client for a channel for a connection made here (KIND 1: to a
   listener of tcpip-forward, 2: to the agent). It may answer later. */
static void
bsshd_link_open (ssh_session session, bsshd_link *l, int kind, const char *addr,
                 int port, const char *origin, int origin_port)
{
  ssh_set_blocking (session, 0);
  int rc = kind == 2 ? ssh_channel_open_auth_agent (l->ch)
                     : ssh_channel_open_reverse_forward (l->ch, addr, port, origin, origin_port);
  ssh_set_blocking (session, 1);
  l->opening = rc == SSH_AGAIN ? kind : 0;
  if (rc != SSH_OK && rc != SSH_AGAIN)
    l->dead = 1;
}

/* Take the connections that wait at LFD, each on a channel of its own. */
static int
bsshd_link_accept (ssh_session session, int lfd, const bsshd_rfwd *forward)
{
  int moved = 0, fd;

  while (moved < 8 && (fd = accept4 (lfd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK)) >= 0)
    {
      char origin[64] = "127.0.0.1";
      int origin_port = 0;
      ssh_channel ch = bsshd_link_count (1) < BSSHD_MAX_RELAY ? ssh_channel_new (session) : NULL;
      bsshd_link *l = ch ? bsshd_link_new (LINK_RELAY, ch) : NULL;

      moved++;
      if (!l)
        {
          if (ch)
            ssh_channel_free (ch);
          close (fd);
          continue;
        }
      bsshd_link_use (l, fd);
      if (forward)
        bsshd_peer_name_port (fd, origin, sizeof origin, &origin_port);
      bsshd_link_open (session, l, forward ? 1 : 2, forward ? forward->addr : "",
                       forward ? forward->port : 0, origin, origin_port);
    }
  return moved;
}

/* Listen for a remote forward that asks for ADDR and *PORT (0: any, which is
   then written there). Every address that this stands for gets a socket, and
   one is enough. The client chooses the address only as far as GatewayPorts
   lets it: by default all but the two addresses of loopback themselves mean
   loopback, so that nobody outside reaches the port. Returns the number of
   sockets in FDS. */
static int
bsshd_listen_forward (const char *addr, int *port, int fds[], int max)
{
  struct addrinfo hints, *res = NULL, *rp;
  char service[16];
  int n = 0;
  memset (&hints, 0, sizeof hints);
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  if (g_gateway_ports == BSSHD_GW_YES
      || (g_gateway_ports == BSSHD_GW_CLIENT && (!*addr || !strcmp (addr, "*"))))
    {
      hints.ai_flags = AI_PASSIVE;
      addr = NULL;
    }
  else if (!strcmp (addr, "localhost")
           || (g_gateway_ports == BSSHD_GW_NO && strcmp (addr, "127.0.0.1")
               && strcmp (addr, "::1")))
    addr = NULL;                        /* without AI_PASSIVE: loopback */
  snprintf (service, sizeof service, "%d", *port);
  if (getaddrinfo (addr, service, &hints, &res) != 0)
    return 0;
  for (rp = res; rp && n < max; rp = rp->ai_next)
    {
      struct sockaddr_storage ss;
      socklen_t sl = sizeof ss;
      int yes = 1;
      in_port_t *at = rp->ai_family == AF_INET
                      ? &((struct sockaddr_in *) rp->ai_addr)->sin_port
                      : rp->ai_family == AF_INET6
                      ? &((struct sockaddr_in6 *) rp->ai_addr)->sin6_port : NULL;
      if (!at)
        continue;
      *at = htons ((uint16_t) *port);   /* that of the first, where any will do */
      int fd = socket (rp->ai_family, rp->ai_socktype | SOCK_CLOEXEC, rp->ai_protocol);
      if (fd < 0)
        continue;
      setsockopt (fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
      if (rp->ai_family == AF_INET6)
        setsockopt (fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof yes);
      if (fd >= FD_SETSIZE || bind (fd, rp->ai_addr, rp->ai_addrlen) != 0
          || listen (fd, 16) != 0 || getsockname (fd, (struct sockaddr *) &ss, &sl) != 0)
        {
          close (fd);
          continue;
        }
      *port = ntohs (ss.ss_family == AF_INET
                     ? ((struct sockaddr_in *) &ss)->sin_port
                     : ((struct sockaddr_in6 *) &ss)->sin6_port);
      fds[n++] = fd;
    }
  freeaddrinfo (res);
  return n;
}

/* May the account have PORT listened at? This process may still be root's, for
   which the kernel would refuse none. */
static int
bsshd_port_allowed (int port)
{
  int first = 1024;
  FILE *f = g_fwd_uid ? fopen ("/proc/sys/net/ipv4/ip_unprivileged_port_start", "re") : NULL;
  if (f)
    {
      if (fscanf (f, "%d", &first) != 1)
        first = 1024;
      fclose (f);
    }
  return !g_fwd_uid || !port || port >= first;
}

/* tcpip-forward, cancel-tcpip-forward and direct-tcpip, refused unless
   forwarding is allowed. A request that fails is answered with a failure
   and the connection goes on, as OpenSSH sshd does. Returns 0 when MSG is
   none of these, 1 when it has been answered, 2 when it is kept. */
static int
bsshd_forward_request (ssh_message msg)
{
  int type = ssh_message_type (msg), subtype = ssh_message_subtype (msg);

  if (type == SSH_REQUEST_GLOBAL && subtype == SSH_GLOBAL_REQUEST_TCPIP_FORWARD)
    {
      const char *addr = ssh_message_global_request_address (msg);
      int port = ssh_message_global_request_port (msg), fds[16], n = 0;
      if (!addr)
        addr = "";
      if (g_fwd_allowed & BSSHD_FWD_REMOTE && bsshd_port_allowed (port)
          && bsshd_forward_permitted (g_fwd_listen, addr, port, 1))
        n = bsshd_listen_forward (addr, &port, fds,
                                  BSSHD_MAX_RFWD - g_n_rfwd < 16
                                  ? BSSHD_MAX_RFWD - g_n_rfwd : 16);
      for (int i = 0; i < n; i++)
        {
          bsshd_nonblocking (fds[i]);
          g_rfwd[g_n_rfwd].fd = fds[i];
          g_rfwd[g_n_rfwd].addr = savestring (addr);
          g_rfwd[g_n_rfwd++].port = port;
        }
      if (!n)
        {
          ssh_message_reply_default (msg);
          return 1;
        }
      ssh_message_global_request_reply_success (msg, (uint16_t) port);
      return 1;
    }
  if (type == SSH_REQUEST_GLOBAL
      && subtype == SSH_GLOBAL_REQUEST_CANCEL_TCPIP_FORWARD)
    {
      const char *addr = ssh_message_global_request_address (msg);
      int port = ssh_message_global_request_port (msg);
      int before = g_n_rfwd;
      for (int i = g_n_rfwd; i-- > 0;)
        if (!strcmp (addr ? addr : "", g_rfwd[i].addr) && port == g_rfwd[i].port)
          {
            close (g_rfwd[i].fd);
            free (g_rfwd[i].addr);
            g_rfwd[i] = g_rfwd[--g_n_rfwd];
          }
      if (g_n_rfwd < before)
        ssh_message_global_request_reply_success (msg, 0);
      else
        ssh_message_reply_default (msg);
      return 1;
    }
  if (type == SSH_REQUEST_CHANNEL_OPEN && subtype == SSH_CHANNEL_DIRECT_TCPIP)
    {
      const char *dst = ssh_message_channel_request_open_destination (msg);
      int dport = ssh_message_channel_request_open_destination_port (msg);
      char portbuf[32];
      struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
      bsshd_link *l = g_fwd_allowed & BSSHD_FWD_LOCAL && bsshd_link_count (1) < BSSHD_MAX_RELAY
                      && bsshd_forward_permitted (g_fwd_open, dst ? dst : "", dport, 0)
                      ? bsshd_link_new (LINK_RELAY, NULL) : NULL;
      snprintf (portbuf, sizeof portbuf, "%d", dport);
      if (l)
        {
          if (getaddrinfo (dst ? dst : "127.0.0.1", portbuf, &hints, &l->ways) != 0)
            l->ways = NULL;
          l->way = l->ways;
          if (bsshd_link_connect (l) == 0)
            {
              l->asked = msg;
              return 2;
            }
          l->dead = 1;
        }
      ssh_message_reply_default (msg);
      return 1;
    }
  return 0;
}

/* ---- sessions ---- */

/* direct is 1 for a Subsystem command and 2 for internal-sftp, which runs in
   the child itself. All else is run by the user's shell. The descriptors of the other links
   are closed on exec: a command that held one would keep its reader waiting. */
static int
bsshd_spawn_command (bsshd_link *l, const char *cmd,
                     const bsshd_target_user *target, int direct)
{
  int ip[2], op[2], ep[2];
  if (pipe2 (ip, O_CLOEXEC) < 0) return -1;
  if (pipe2 (op, O_CLOEXEC) < 0) { close (ip[0]); close (ip[1]); return -1; }
  if (pipe2 (ep, O_CLOEXEC) < 0)
    { close (ip[0]); close (ip[1]); close (op[0]); close (op[1]); return -1; }
  struct bsshd_child_guard guard;
  bsshd_child_guard_begin (&guard);
  pid_t pid = fork ();
  if (pid < 0)
    {
      bsshd_child_guard_parent_end (&guard);
      close (ip[0]); close (ip[1]); close (op[0]);
      close (op[1]); close (ep[0]); close (ep[1]);
      return -1;
    }
  if (pid == 0)
    {
      bsshd_child_guard_child_end (&guard);
      bsshd_session_child_enter (target);
      close (ip[1]); close (op[0]); close (ep[0]);
      bsshd_give_session_fd (ip[0], target);
      bsshd_give_session_fd (op[1], target);
      bsshd_give_session_fd (ep[1], target);
      if (dup2 (ip[0], STDIN_FILENO) < 0 || dup2 (op[1], STDOUT_FILENO) < 0
          || dup2 (ep[1], STDERR_FILENO) < 0)
        _exit (127);
      close (ip[0]); close (op[1]); close (ep[1]);
      const char *shell = "/bin/bash";
      if (target && target->enabled)
        {
          char drop_err[BC_PD_ERR_MAX];
          if (target->user.home[0] && chdir (target->user.home) < 0)
            {
              fprintf (stderr, "sshd: chdir %s: %s\n",
                       target->user.home, strerror (errno));
              _exit (127);
            }
          if (geteuid () == 0 &&
              bc_privdrop_to_user (target->user.uid, target->user.gid,
                                   target->groups, target->ngroups,
                                   drop_err, sizeof drop_err) < 0)
            {
              fprintf (stderr, "sshd: privdrop %s: %s\n",
                       target->user.name, drop_err);
              _exit (127);
            }
          if (geteuid () != target->user.uid || getegid () != target->user.gid)
            _exit (127);
          shell = target->user.shell[0] ? target->user.shell : "/bin/bash";
        }
      if (direct)
        {
          char storage[512];
          char *argv[16];
          snprintf (storage, sizeof storage, "%s", cmd ? cmd : "");
          int argc = bsshd_split_command (storage, argv, 16);
          /* The place of a program that is not installed is taken by our own
             only where the program could have been run. */
          if (argc > 0
              && (direct == 2 || (bsshd_debian_sftp_server (argv[0])
                                  && bsshd_shell_runs (shell))))
            {
              bsshd_session_child_signals ();
              bsshd_close_from (3);
              sv.from = g_ssh_have_conn ? g_ssh_connection_env : "";
              sv_main (argc, argv);
            }
        }
      bsshd_exec_child (shell, cmd, target, NULL, NULL);
      _exit (127);
    }
  bsshd_child_guard_parent_end (&guard);
  close (ip[0]); close (op[1]); close (ep[1]);
  l->pid = pid;
  l->in = ip[1];
  l->out[0] = op[0];
  l->out[1] = ep[0];
  bsshd_nonblocking (l->in);
  bsshd_nonblocking (l->out[0]);
  bsshd_nonblocking (l->out[1]);
  return 0;
}

/* The session of L has its request: start it. CMD is NULL for a shell. WANTED
   is what the client asked for where the key has a command of its own. */
static void
bsshd_link_start (bsshd_link *l, const char *cmd, const char *wanted,
                  const bsshd_target_user *target, int direct)
{
  int rc;

  if (l->agent.requested)
    {
      l->agent_fd = bsshd_make_agent_listener (l->agent_dir, sizeof l->agent_dir, l->agent_path,
                                               sizeof l->agent_path, target);
      if (l->agent_fd >= 0)
        {
          bsshd_nonblocking (l->agent_fd);
          bsshd_link_env (l, "SSH_AUTH_SOCK", l->agent_path);
        }
    }
  /* The child reads these. */
  memcpy (g_sessenv_name, l->env_name, sizeof g_sessenv_name);
  memcpy (g_sessenv_val, l->env_value, sizeof g_sessenv_val);
  g_n_sessenv = l->n_env;
  g_original_command = wanted;
  snprintf (g_pty_term, sizeof g_pty_term, "%s", l->term);
  if (l->pty && !direct)
    {
      int fd = -1;
      l->kind = LINK_PTY;
      rc = l->pid = bsshd_spawn_pty_shell (target, l->rows, l->cols, cmd, &fd, &l->owner);
      if (rc >= 0)
        bsshd_link_use (l, fd);
    }
  else
    {
      l->kind = LINK_COMMAND;
      rc = bsshd_spawn_command (l, cmd, target, direct);
    }
  g_n_sessenv = 0;
  g_original_command = NULL;
  if (rc < 0)
    {
      l->pid = 0;
      l->exited = 1;
      l->status = 127 << 8;
      return;
    }
#ifdef SYS_pidfd_open
  l->pidfd = (int) syscall (SYS_pidfd_open, l->pid, 0);
#endif
}

/* A request on the connection. 1: MSG is kept, the caller does not free it. */
static int
bsshd_link_message (ssh_session session, ssh_message msg, const bsshd_target_user *target,
                    int allow_agent_forwarding, const bsshd_authz_options *authz, int *served)
{
  int type = ssh_message_type (msg), subtype = ssh_message_subtype (msg);
  int forward = bsshd_forward_request (msg);
  const char *forced = authz && authz->forced ? authz->forced_command : NULL;
  bsshd_link *l;

  if (forward)
    {
      *served = 1;
      return forward == 2;
    }
  if (type == SSH_REQUEST_CHANNEL_OPEN && subtype == SSH_CHANNEL_SESSION && bsshd_link_count (0) < g_max_sessions
      && (l = bsshd_link_new (LINK_SETUP, NULL)) != NULL)
    {
      l->ch = ssh_message_channel_request_open_reply_accept (msg);
      if (!l->ch)
        l->dead = 1;
      else if (allow_agent_forwarding)
        {
          l->callbacks.userdata = &l->agent;
          l->callbacks.channel_auth_agent_req_function = bsshd_agent_req_cb;
          ssh_callbacks_init (&l->callbacks);
          ssh_set_channel_callbacks (l->ch, &l->callbacks);
        }
      return 0;
    }
  if (type != SSH_REQUEST_CHANNEL)
    {
      ssh_message_reply_default (msg);
      return 0;
    }
  l = bsshd_link_of (ssh_message_channel_request_channel (msg));
  if (!l)
    return 0;                           /* its channel is gone: nobody to answer */
  if (l->kind == LINK_PTY && subtype == SSH_CHANNEL_REQUEST_WINDOW_CHANGE)
    {
      struct winsize size = { .ws_row = (unsigned short) ssh_message_channel_request_pty_height (msg),
                              .ws_col = (unsigned short) ssh_message_channel_request_pty_width (msg) };
      if (l->fd >= 0 && size.ws_row > 0 && size.ws_col > 0)
        ioctl (l->fd, TIOCSWINSZ, &size);
      ssh_message_channel_request_reply_success (msg);
      return 0;
    }
  if (l->kind == LINK_SETUP && subtype == SSH_CHANNEL_REQUEST_ENV)
    {
      /* Only names AcceptEnv allows; one place is left for the agent. */
      const char *name = ssh_message_channel_request_env_name (msg);
      if (name && bsshd_acceptenv_allows (name))
        {
          if (l->n_env < BSSHD_MAX_SESSENV - 1)
            bsshd_link_env (l, name, ssh_message_channel_request_env_value (msg));
          ssh_message_channel_request_reply_success (msg);
          return 0;
        }
    }
  /* PermitTTY no (global) or no-pty of the key: refused below. */
  else if (l->kind == LINK_SETUP && subtype == SSH_CHANNEL_REQUEST_PTY && g_permit_tty && !(authz && authz->no_pty))
    {
      int width = ssh_message_channel_request_pty_width (msg), height = ssh_message_channel_request_pty_height (msg);
      if (width > 0) l->cols = width;
      if (height > 0) l->rows = height;
      const char *term = ssh_message_channel_request_pty_term (msg);
      snprintf (l->term, sizeof l->term, "%s", term ? term : "");
      l->pty = 1;
      ssh_message_channel_request_reply_success (msg);
      return 0;
    }
  else if (l->kind == LINK_SETUP && (subtype == SSH_CHANNEL_REQUEST_EXEC || subtype == SSH_CHANNEL_REQUEST_SHELL
                                     || subtype == SSH_CHANNEL_REQUEST_SUBSYSTEM))
    {
      const char *cmd = subtype == SSH_CHANNEL_REQUEST_EXEC ? ssh_message_channel_request_command (msg) : NULL;
      const char *wanted = NULL;
      const struct bsshd_subsystem *sub = NULL;
      int direct = 0;

      if (subtype == SSH_CHANNEL_REQUEST_EXEC && !cmd)
        cmd = "";
      if (subtype == SSH_CHANNEL_REQUEST_SUBSYSTEM && (sub = bsshd_subsystem_lookup (ssh_message_channel_request_subsystem (msg))))
        {
          cmd = sub->command;
          direct = sub->internal_sftp ? 2 : 1;
        }
      /* A key with a command of its own gets that one, whatever is asked for. */
      if (forced && (subtype != SSH_CHANNEL_REQUEST_SUBSYSTEM || sub))
        {
          wanted = cmd;
          cmd = forced;
          direct = 0;
        }
      /* A subsystem needs a Subsystem line: SFTP is not implicit. */
      if (cmd || subtype == SSH_CHANNEL_REQUEST_SHELL)
        {
          char *copy = cmd ? strdup (cmd) : NULL;
          ssh_message_channel_request_reply_success (msg);
          bsshd_link_start (l, cmd ? copy ? copy : "" : NULL, wanted, target, direct);
          free (copy);
          *served = 1;
          return 0;
        }
    }
  ssh_message_reply_default (msg);
  return 0;
}

/* Move what can be moved on L without waiting. 1: something was. */
static int
bsshd_link_step (ssh_session session, bsshd_link *l)
{
  int moved = 0;

  if (l->dead)
    return 1;
  if (l->asked)
    return bsshd_link_connected (l);
  if (l->opening)
    {
      bsshd_link_open (session, l, l->opening, "", 0, "", 0);
      return !l->opening;
    }
  if (l->ch && !ssh_channel_is_open (l->ch))
    {
      bsshd_link_leave (l);
      moved = 1;
    }
  if (l->kind == LINK_SETUP)
    {
      l->dead = !l->ch;
      return moved;
    }
  if (l->agent_fd >= 0)
    moved |= bsshd_link_accept (session, l->agent_fd, NULL);

  /* From the client. */
  if (!l->held_n && !l->client_done)
    {
      int avail = ssh_channel_poll_timeout (l->ch, 0, 0);
      if (avail > 0)
        avail = ssh_channel_read (l->ch, l->held, avail < BSSHD_LINK_ROOM ? (uint32_t) avail : BSSHD_LINK_ROOM, 0);
      if (avail > 0)
        l->held_n = l->in >= 0 ? (size_t) avail : 0;
      else if (avail < 0 || ssh_channel_is_eof (l->ch))
        l->client_done = 1;
      l->held_at = 0;
      moved |= avail != 0 || l->client_done;
    }
  while (l->held_n && l->in >= 0)
    {
      ssize_t w = write (l->in, l->held + l->held_at, l->held_n);
      if (w > 0)
        {
          l->held_at += (size_t) w;
          l->held_n -= (size_t) w;
          moved = 1;
        }
      else if (w < 0 && errno == EINTR)
        continue;
      else if (w < 0 && errno == EAGAIN)
        break;                          /* full for now */
      else                              /* nobody reads there any more */
        {
          if (l->kind == LINK_RELAY)
            {
              l->dead = 1;
              return 1;
            }
          bsshd_link_end_in (l);
          if (l->kind == LINK_COMMAND && l->ch)
            bashos_channel_send_eow (l->ch);
          moved = 1;
        }
    }
  if (l->client_done && !l->held_n && l->in >= 0)
    {
      bsshd_link_end_in (l);            /* the command sees the end */
      moved = 1;
    }

  /* To the client. When it reads no more, the command finds out by writing.
     The channel stays open here as long as there is input to read from it. */
  if ((l->out[0] >= 0 || l->out[1] >= 0) && l->ch && bashos_channel_is_closing (l->ch))
    {
      bsshd_link_end_out (l);
      moved = 1;
    }
  if (l->kind == LINK_COMMAND && l->out[0] >= 0 && l->ch && bashos_channel_is_eow (l->ch))
    {
      bsshd_link_close (l, &l->out[0]);
      l->back_n[0] = 0;
      moved = 1;
    }
  for (int e = 0; e < 2; e++)
    {
      if (!l->back_n[e] && l->out[e] >= 0)
        {
          ssize_t r = read (l->out[e], l->back[e], sizeof l->back[e]);
          l->back_at[e] = 0;
          if (r > 0)
            l->back_n[e] = (size_t) r;
          else if (r == 0 || (errno != EINTR && errno != EAGAIN))
            {
              bsshd_link_close (l, &l->out[e]);
              moved = 1;
            }
        }
      size_t room = l->back_n[e] && l->ch ? ssh_channel_window_size (l->ch) : 0;
      if (room > l->back_n[e])
        room = l->back_n[e];
      if (room)
        {
          const char *p = l->back[e] + l->back_at[e];
          int w = e ? ssh_channel_write_stderr (l->ch, p, (uint32_t) room) : ssh_channel_write (l->ch, p, (uint32_t) room);
          moved = 1;
          if (w < 0)
            {
              bsshd_link_leave (l);
              break;
            }
          l->back_at[e] += (size_t) w;
          l->back_n[e] -= (size_t) w;
        }
    }
  int ended = l->out[0] < 0 && l->out[1] < 0 && !l->back_n[0] && !l->back_n[1];

  if (l->kind == LINK_RELAY)
    {   /* each direction ends on its own, so a peer that answers only after
           the other side has finished still gets its answer through */
      if (ended && l->ch && !l->eof_sent)
        {
          ssh_channel_send_eof (l->ch);
          l->eof_sent = moved = 1;
        }
      l->dead = ended && l->in < 0;
      return moved | l->dead;
    }

  if (!l->exited)
    {
      pid_t w = waitpid (l->pid, &l->status, WNOHANG);
      if (w == l->pid || (w < 0 && errno == ECHILD))
        {
          if (w < 0)
            l->status = 127 << 8;
          l->exited = moved = 1;
          if (l->pidfd >= 0)
            close (l->pidfd);
          l->pidfd = -1;
        }
    }
  if (ended && !l->exited)
    {   /* a command may read on although it has closed its output, as in
           `exec cat > FILE 2>&1'; when nobody reads either, the client is told */
      struct pollfd reader = { l->in, 0, 0 };
      bsshd_link_hang_up (l);
      if (l->kind == LINK_COMMAND && l->in >= 0 && poll (&reader, 1, 0) > 0 && reader.revents & POLLERR)
        {
          bsshd_link_end_in (l);
          if (l->ch)
            bashos_channel_send_eow (l->ch);
          moved = 1;
        }
    }
  if (ended && l->exited)
    {
      if (l->ch && bsshd_send_status (l->ch, WIFSIGNALED (l->status) ? BSSHD_BY_SIGNAL + WTERMSIG (l->status)
                                                                    : WEXITSTATUS (l->status)) == SSH_OK)
        ssh_channel_send_eof (l->ch);
      l->dead = 1;
    }
  return moved | l->dead;
}

/* Wait until something can move. */
static void
bsshd_serve_wait (ssh_session session)
{
  struct pollfd fds[1 + BSSHD_MAX_RFWD + 5 * BSSHD_MAX_LINK];
  nfds_t n = 0;

#define WATCH(f, e) (fds[n++] = (struct pollfd) { (f), (e), 0 })
  WATCH (ssh_get_fd (session), POLLIN);
  for (int i = 0; i < g_n_rfwd; i++)
    WATCH (g_rfwd[i].fd, POLLIN);
  for (int i = 0; i < g_n_link; i++)
    {
      const bsshd_link *l = g_link[i];
      if (l->asked)
        WATCH (l->fd, POLLOUT);
      if (l->asked || l->opening)
        continue;
      if (l->agent_fd >= 0)
        WATCH (l->agent_fd, POLLIN);
      if (l->in >= 0 && (l->held_n || (l->kind == LINK_COMMAND && l->out[0] < 0 && l->out[1] < 0)))
        WATCH (l->in, l->held_n ? POLLOUT : 0);
      for (int e = 0; e < 2; e++)
        if (!l->back_n[e] && l->out[e] >= 0)
          WATCH (l->out[e], POLLIN);
      if (l->pidfd >= 0)
        WATCH (l->pidfd, POLLIN);
    }
#undef WATCH
  poll (fds, n, 1000);
}

/* Serve an authenticated connection until the client ends it. */
static int
bsshd_serve (ssh_session session, const bsshd_target_user *target, int allow_forwarding,
             int allow_agent_forwarding, const bsshd_authz_options *authz)
{
  int served = 0;
  struct bsshd_child_guard guard;
  struct sigaction ignore = { .sa_handler = SIG_IGN }, before;

  if (authz && authz->no_port_forwarding)
    allow_forwarding = 0;
  if (authz && authz->no_agent_forwarding)
    allow_agent_forwarding = 0;
  if (authz)
    {
      g_fwd_open = authz->open;
      g_fwd_listen = authz->listen;
      g_key_env = authz->env;
    }
  g_fwd_allowed = allow_forwarding;
  g_fwd_uid = target && target->enabled ? target->user.uid : geteuid ();
  bsshd_child_guard_begin (&guard);     /* the shell's own handler must not take the commands' status */
  sigaction (SIGPIPE, &ignore, &before);
  for (;;)
    {
      int moved = 0;
      ssh_message msg;

      ssh_set_blocking (session, 0);
      msg = ssh_message_get (session);
      ssh_set_blocking (session, 1);
      if (msg)
        {
          if (!bsshd_link_message (session, msg, target, allow_agent_forwarding, authz, &served))
            ssh_message_free (msg);
          moved = 1;
        }
      else if (!ssh_is_connected (session)
               || ssh_get_status (session) & (SSH_CLOSED | SSH_CLOSED_ERROR | SSH_READ_EOF))
        break;
      for (int i = 0; i < g_n_rfwd; i++)
        moved |= bsshd_link_accept (session, g_rfwd[i].fd, &g_rfwd[i]);
      for (int i = 0; i < g_n_link; i++)
        moved |= bsshd_link_step (session, g_link[i]);
      for (int i = 0; i < g_n_link; )
        if (g_link[i]->dead)
          {
            bsshd_link_free (g_link[i], 0);
            g_link[i] = g_link[--g_n_link];
          }
        else
          i++;
      if (!moved)
        bsshd_serve_wait (session);
    }
  /* Whether the client ended it by itself after some work, or something failed. */
  int rc = served && (ssh_get_status (session) & SSH_READ_EOF) ? 0 : -1;
  for (int i = 0; i < g_n_rfwd; i++)
    {
      close (g_rfwd[i].fd);
      free (g_rfwd[i].addr);
    }
  g_n_rfwd = 0;
  /* First all descriptors go, then the wait: one command may wait for another. */
  for (int i = 0; i < g_n_link; i++)
    {
      bsshd_link_leave (g_link[i]);
      bsshd_link_end_in (g_link[i]);
    }
  while (g_n_link)
    bsshd_link_free (g_link[--g_n_link], 1);
  sigaction (SIGPIPE, &before, NULL);
  bsshd_child_guard_parent_end (&guard);
  return rc;
}

static void bsshd_reload_config_if_requested (const char *config_path,
                                              const char **addr,
                                              const char **port,
                                              const char **key,
                                              int *key_explicit,
                                              int *auth_methods,
                                              int *allow_forwarding,
                                              int *allow_agent_forwarding);

static int
run_encrypted (const char *addr, const char *port, const char *key,
	       int once, long max_conn, long auth_fail_max,
	       long auth_fail_window_s, long auth_fail_cooldown_s,
	       const bsshd_target_user *target, int auth_methods,
	       int allow_forwarding, int allow_agent_forwarding,
	       const char *config_path)
{
  if (bsshd_libssh_ensure_initialized () < 0)
    { builtin_error ("encrypted: ssh_init failed"); return EXECUTION_FAILURE; }
  ssh_bind bind = ssh_bind_new ();
  if (!bind)
    { builtin_error ("encrypted: ssh_bind_new failed"); return EXECUTION_FAILURE; }
  int no = 0;
  ssh_bind_options_set (bind, SSH_BIND_OPTIONS_PROCESS_CONFIG, &no);
  if (ssh_bind_options_set (bind, SSH_BIND_OPTIONS_BINDADDR, addr) != SSH_OK ||
      ssh_bind_options_set (bind, SSH_BIND_OPTIONS_BINDPORT_STR, port) != SSH_OK ||
      ssh_bind_options_set (bind, SSH_BIND_OPTIONS_HOSTKEY, key) != SSH_OK)
    {
      builtin_error ("encrypted: bind options: %s", ssh_get_error (bind));
      ssh_bind_free (bind);
      return EXECUTION_FAILURE;
    }
  /* F06 item 2: additional configured HostKeys (the primary `key` was applied
     above; libssh keeps one per algorithm, so this stages rotation/choice). */
  /* As OpenSSH's sshd does, a further key that cannot be loaded is
     reported and skipped; the server still offers the others. */
  for (int hk = 0; hk < g_n_hostkeys; hk++)
    if (ssh_bind_options_set (bind, SSH_BIND_OPTIONS_HOSTKEY, g_hostkeys[hk]) != SSH_OK)
      builtin_warning ("encrypted: HostKey %s not loaded: %s", g_hostkeys[hk],
                       ssh_get_error (bind));
  /* F06 item 5: apply the crypto allow-lists. A disallowed/unknown algorithm
     name makes ssh_bind_options_set fail → refuse to start (fail-closed). */
  if ((g_ssh_ciphers[0]
       && (ssh_bind_options_set (bind, SSH_BIND_OPTIONS_CIPHERS_C_S, g_ssh_ciphers) != SSH_OK
        || ssh_bind_options_set (bind, SSH_BIND_OPTIONS_CIPHERS_S_C, g_ssh_ciphers) != SSH_OK))
      || (g_ssh_macs[0]
       && (ssh_bind_options_set (bind, SSH_BIND_OPTIONS_HMAC_C_S, g_ssh_macs) != SSH_OK
        || ssh_bind_options_set (bind, SSH_BIND_OPTIONS_HMAC_S_C, g_ssh_macs) != SSH_OK))
      || (g_ssh_kex[0]
       && ssh_bind_options_set (bind, SSH_BIND_OPTIONS_KEY_EXCHANGE, g_ssh_kex) != SSH_OK))
    {
      builtin_error ("encrypted: rejected crypto allow-list (Ciphers/MACs/KexAlgorithms): %s", ssh_get_error (bind));
      ssh_bind_free (bind);
      return EXECUTION_FAILURE;
    }
  if (ssh_bind_listen (bind) != SSH_OK)
    {
      builtin_error ("encrypted: listen %s:%s: %s", addr, port, ssh_get_error (bind));
      ssh_bind_free (bind);
      return EXECUTION_FAILURE;
    }
  stop_server = 0;
  reload_server = 0;
  install_term_handlers ();
  bsshd_write_pidfile ();
  fprintf (stderr, "sshd encrypted listening addr=%s port=%s\n", addr, port);
  long served = 0;
  int result = EXECUTION_SUCCESS;
  /* The shell's own handler would take the children and their statuses. */
  struct sigaction on_child, before;
  memset (&on_child, 0, sizeof on_child);
  on_child.sa_handler = bsshd_on_child;
  on_child.sa_flags = SA_NOCLDSTOP;
  sigemptyset (&on_child.sa_mask);
  g_n_served = 0;
  if (!once)
    sigaction (SIGCHLD, &on_child, &before);
  int lfd = ssh_bind_get_fd (bind);
  fcntl (lfd, F_SETFL, fcntl (lfd, F_GETFL) | O_NONBLOCK);
  /* These arrive only while the server waits, or one that came between the
     look at stop_server and the waiting would be noticed with the next client. */
  sigset_t held, shell_mask, wait_mask;
  sigemptyset (&held);
  sigaddset (&held, SIGTERM);
  sigaddset (&held, SIGINT);
  sigaddset (&held, SIGHUP);
  sigaddset (&held, SIGCHLD);
  sigprocmask (SIG_BLOCK, &held, &shell_mask);
  wait_mask = shell_mask;
  sigdelset (&wait_mask, SIGTERM);
  sigdelset (&wait_mask, SIGINT);
  sigdelset (&wait_mask, SIGHUP);
  sigdelset (&wait_mask, SIGCHLD);
  for (;;)
    {
      /* ppoll() lets no signal in while a client is there already. */
      sigprocmask (SIG_SETMASK, &wait_mask, NULL);
      sigprocmask (SIG_BLOCK, &held, NULL);
      if (stop_server) break;
      bsshd_reap_children (auth_fail_window_s);
      int key_explicit = 1;
      bsshd_reload_config_if_requested (config_path, &addr, &port, &key,
                                        &key_explicit, &auth_methods,
                                        &allow_forwarding,
                                        &allow_agent_forwarding);
      if (max_conn > 0 && served >= max_conn)
        { fprintf (stderr, "sshd: reached --max-conn limit (%ld)\n", max_conn); break; }
      struct sockaddr_storage peer;
      socklen_t peer_len = sizeof peer;
      struct pollfd client = { lfd, POLLIN, 0 };
      if (ppoll (&client, 1, NULL, &wait_mask) < 0)
        {
          if (errno == EINTR) continue;
          break;
        }
      int cfd = accept4 (lfd, (struct sockaddr *) &peer, &peer_len, SOCK_CLOEXEC);
      if (cfd < 0)
        {
          if (errno == EBADF || errno == EINVAL || errno == ENOTSOCK) break;
          /* A client that has gone is no reason to end, nor is a moment
             without memory or descriptors, which is given some time. */
          if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM)
            usleep (100000);
          continue;
        }
      bsshd_reap_children (auth_fail_window_s);

      int slot = -1;
      char peer_ip[48] = "";
      bsshd_peer_key (&peer, peer_ip, sizeof peer_ip);
      if (auth_fail_max > 0 && peer_ip[0])
        {
          slot = bsshd_peer_slot (peer_ip);
          time_t now = time (NULL);
          if (bsshd_peer_blocked (slot, auth_fail_max, auth_fail_window_s,
                                  auth_fail_cooldown_s, now))
            {
              if (!bsshd_fail_tbl[slot].blocked_logged)
                fprintf (stderr, "sshd: %s has to wait after %d connections with a refused login\n",
                         peer_ip, bsshd_fail_tbl[slot].fails);
              bsshd_fail_tbl[slot].blocked_logged = 1;
              close (cfd);
              served++;
              if (once) break;
              continue;
            }
        }

      int news[2] = { -1, -1 };
      if (!once)
        {
          if (bsshd_too_many_startups ())
            {
              static const char text[] = "Not allowed at this time\r\n";
              send (cfd, text, sizeof text - 1, MSG_DONTWAIT | MSG_NOSIGNAL);
              close (cfd);
              served++;
              continue;
            }
          if (bsshd_served_room () < 0 || pipe2 (news, O_CLOEXEC | O_NONBLOCK) < 0)
            {
              close (cfd);
              served++;
              continue;
            }
        }

      struct bsshd_child_guard guard;
      bsshd_route_latch ();
      if (once)
        {
          if (bsshd_v2_child_guard_begin (&guard) < 0)
            { close (cfd); result = EXECUTION_FAILURE; break; }
        }
      else bsshd_child_guard_begin (&guard);
      pid_t pid = fork ();
      if (pid < 0)
        {
          bsshd_child_guard_parent_end (&guard);
          close (cfd);
          if (!once) { close (news[0]); close (news[1]); }
          served++;
          if (once) { result = EXECUTION_FAILURE; break; }
          continue;
        }
	      if (pid == 0)
	        {
	          bsshd_child_guard_child_end (&guard);
	          bsshd_install_default_term_handlers ();
	          sigprocmask (SIG_SETMASK, &wait_mask, NULL);
	          for (size_t i = 0; i < g_n_served; i++)
	            if (g_served[i].fd >= 0) close (g_served[i].fd);
	          g_n_served = 0;
	          if (news[0] >= 0) close (news[0]);
	          g_news_fd = news[1];
	          /* The connection process never accepts: drop its copy of the
	             listening socket, so the port is free as soon as the listener
	             itself exits and a restarted server can bind it at once. */
	          if (lfd >= 0)
	            {
	              close (lfd);
	              ssh_bind_set_fd (bind, SSH_INVALID_SOCKET);
	            }
	          char sid[64], peer_label[64] = "";
          bsshd_peer_to_str (&peer, peer_label, sizeof peer_label);
          bsshd_record_ssh_connection (cfd);
          bsshd_session_record (sid, sizeof sid, "encrypted", peer_label);
          ssh_session session = ssh_new ();
          if (session && g_ssh_rekey_data > 0)
            ssh_options_set (session, SSH_OPTIONS_REKEY_DATA, &g_ssh_rekey_data);
          bsshd_target_user auth_target;
          const bsshd_target_user *session_target = target;
          bsshd_authz_options authz;
          bsshd_authz_options_clear (&authz);
          char auth_user[BC_PD_NAME_MAX] = "";
          int authed_by_password = 0;
	  int hc = -1;
          /* F06 item 6a: LoginGraceTime — bound the connect→auth window. */
          if (g_login_grace_s > 0)
            {
              signal (SIGALRM, bsshd_login_grace_alarm);
              alarm ((unsigned int) g_login_grace_s);
            }
	  if (session && ssh_bind_accept_fd (bind, session, cfd) == SSH_OK
	      && ssh_handle_key_exchange (session) == SSH_OK
	      && bsshd_encrypted_auth (session, target, auth_methods,
                                       peer_label, auth_user, sizeof auth_user,
                                       &authz, &authed_by_password, &auth_target) == 0)
            {
              alarm (0);   /* authed within grace; disarm the deadline */
              /* What stops the server signals its process group. A login goes on,
                 with the command that restarts the server perhaps. */
              if (!once)
                setsid ();
              if (g_authority_v2_encoding && authed_by_password)
                {
                  if (!auth_target.enabled) _exit (126);
                  session_target = &auth_target;
                }
              else if ((!target || !target->enabled) && auth_user[0]
                  && bsshd_fill_target_user (auth_user, &auth_target) == 0)
                /* Always adopt the authenticated account, including when
                   this process is already that uid, so HOME, SHELL, and the
                   login environment come from the account rather than the
                   daemon. */
                session_target = &auth_target;
              /* F06 server Match: apply per-connection overrides keyed on the
                 peer address + authed user. This is a forked per-connection
                 child, so mutating the globals / locals here is connection-local
                 and feeds the PermitRootLogin / PermitTTY / forwarding decisions
                 below (and inside the channel handler). */
              if (g_n_match > 0)
                {
                  int er = g_permit_root, et = g_permit_tty;
                  int ef = allow_forwarding, ea = allow_agent_forwarding;
                  bsshd_match_apply (peer_label, auth_user, &er, &et, &ef, &ea);
                  g_permit_root = er; g_permit_tty = et;
                  allow_forwarding = ef; allow_agent_forwarding = ea;
                }
              /* F06 item 6a: PermitRootLogin — gate a uid-0 target.
                 no → always reject; prohibit-password → reject only if the
                 session authed by password (pubkey root still permitted). */
              if (session_target && session_target->user.uid == 0
                  && (g_permit_root == 0
                      || (g_permit_root == 2 && authed_by_password)))
                {
                  fprintf (stderr, "sshd: root login refused (PermitRootLogin)\n");
                  hc = -1;
                }
              else
                hc = bsshd_serve (session, session_target,
                                                     allow_forwarding,
                                                     allow_agent_forwarding,
                                                     &authz);
            }
          if (session)
            {
              ssh_disconnect (session);
              ssh_free (session);
            }
          close (cfd);
          bsshd_session_remove (sid);
          _exit (hc < 0 ? 1 : 0);
        }
      close (cfd);
      if (once)
        {
          /* Keep the one-connection launcher alive until its owned child
             finishes. Restore Bash's SIGCHLD state only after the exact wait;
             its handler must not steal the child or orphan the connection.
             The status reports that the one connection was served, as it
             always has: a refused login or a client's own disconnect is the
             session's outcome, not a server failure. */
          int status = 0;
          pid_t waited;
          do { waited = waitpid (pid, &status, 0); } while (waited < 0 && errno == EINTR);
          bsshd_child_guard_parent_end (&guard);
          result = waited != pid ? EXECUTION_FAILURE :
                   WIFSIGNALED (status) ? 128 + WTERMSIG (status) : EXECUTION_SUCCESS;
          break;
        }
      close (news[1]);
      struct bsshd_served *c = &g_served[g_n_served++];
      c->pid = pid;
      c->fd = news[0];
      c->logged_in = 0;
      snprintf (c->ip, sizeof c->ip, "%s", peer_ip);
      bsshd_child_guard_parent_end (&guard);
      served++;
    }
  bsshd_reap_children (auth_fail_window_s);
  if (!once)
    sigaction (SIGCHLD, &before, NULL);
  sigprocmask (SIG_SETMASK, &shell_mask, NULL);
  bsshd_unlink_pidfile ();
  ssh_bind_free (bind);
  return result;
}
#endif

static char *
bsshd_trim (char *s)
{
  while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
    s++;
  char *end = s + strlen (s);
  while (end > s && (end[-1] == ' ' || end[-1] == '\t' ||
                     end[-1] == '\r' || end[-1] == '\n'))
    *--end = '\0';
  return s;
}

static int
bsshd_config_bool (const char *s, int *out)
{
  if (!s || !out)
    return -1;
  if (!strcasecmp (s, "yes") || !strcasecmp (s, "true") ||
      !strcasecmp (s, "on") || !strcmp (s, "1"))
    { *out = 1; return 0; }
  if (!strcasecmp (s, "no") || !strcasecmp (s, "false") ||
      !strcasecmp (s, "off") || !strcmp (s, "0"))
    { *out = 0; return 0; }
  return -1;
}

#define BSSHD_INCLUDE_MAX_DEPTH 16
/* Of these the first value counts, as in OpenSSH: in the files as they are
   read, Include where it stands, and in each Match block for itself. */
static const char *const bsshd_single[] = {
  "AuthorizedKeysFile", "PasswordAuthentication", "PubkeyAuthentication",
  "AllowTcpForwarding", "GatewayPorts", "AllowAgentForwarding", "Ciphers",
  "MACs", "KexAlgorithms", "RekeyLimit", "PermitRootLogin", "MaxAuthTries",
  "LoginGraceTime", "PermitTTY", "Banner", "MaxStartups",
  "PermitUserEnvironment", "MaxSessions"
};
static unsigned g_config_seen;
static char *g_keys_of_file;    /* where AuthorizedKeysFile has put us */

/* Take the next word of a line; quotes hold blanks and are left out. Return 1,
   0 at the end of the line, -1 when a quote is not closed. */
static int
bsshd_config_word (char **at, char **word)
{
  char *p = *at + strspn (*at, " \t"), *out = p, quote = 0;
  if (!*p) return 0;
  *word = p;
  for (; *p && (quote || (*p != ' ' && *p != '\t')); p++)
    if (quote ? *p == quote : *p == '"' || *p == '\'')
      quote = quote ? 0 : *p;
    else
      *out++ = *p;
  if (quote) return -1;
  *at = *p ? p + 1 : p;
  *out = '\0';
  return 1;
}

static int
bsshd_apply_config (const char *path, const char **addr, const char **port,
                    const char **key, int *key_explicit, int *auth_methods,
                    int *allow_forwarding, int *allow_agent_forwarding, int depth)
{
  FILE *f = fopen (path, "r");
  if (!f)
    { builtin_error ("run: config %s: %s", path, strerror (errno)); return -1; }
  char line[1024];
  int lineno = 0;
  int cur_match = -1;          /* index into g_match, or -1 in the global section */
  if (depth == 0)
    g_config_seen = 0;
  while (fgets (line, sizeof line, f))
    {
      lineno++;
      if (!strchr (line, '\n') && strlen (line) == sizeof line - 1)
        { builtin_error ("run: config %s:%d: line too long", path, lineno); fclose (f); return -1; }
      char *hash = strchr (line, '#');
      if (hash) *hash = '\0';
      char *p = bsshd_trim (line);
      if (!*p)
        continue;
      char *keyw = p;
      while (*p && *p != ' ' && *p != '\t' && *p != '=')
        p++;
      /* F06 server Match: a `Match <criteria...>` line starts a conditional
         block. Handle it here, before the single-token value extraction below
         (criteria are multi-token, e.g. `address 10.0.0.0/24`). keyw is not yet
         NUL-terminated, so match on length: keyw spans [keyw, p). */
      if ((p - keyw) == 5 && strncasecmp (keyw, "Match", 5) == 0)
        {
          char *crit = bsshd_trim (p);
          if (g_n_match >= BSSHD_MAX_MATCH)
            { builtin_error ("run: config %s:%d: too many Match blocks", path, lineno); fclose (f); return -1; }
          cur_match = g_n_match++;
          struct bsshd_match_block *mb = &g_match[cur_match];
          memset (mb, 0, sizeof *mb);
          mb->ov_permit_root = mb->ov_permit_tty = mb->ov_allow_fwd = mb->ov_allow_agent = -1;
          char *tok, *v;
          int got;
          while ((got = bsshd_config_word (&crit, &tok)) > 0)
            {
              if (!strcasecmp (tok, "all")) { mb->crit_all = 1; continue; }
              if ((v = strchr (tok, '='))) *v++ = '\0';
              else if (bsshd_config_word (&crit, &v) <= 0) v = NULL;
              int user = !strcasecmp (tok, "user");
              if (!user && strcasecmp (tok, "address"))
                { builtin_error ("run: config %s:%d: unsupported Match criterion: %s (want all|user|address)", path, lineno, tok); fclose (f); return -1; }
              char *to = user ? mb->crit_user : mb->crit_addr;
              if (!v || !*v || *to || strchr (v, '\\')
                  || (!user && bsshd_address_list (NULL, v) == -2))
                { builtin_error ("run: config %s:%d: Match %s needs one list of %s, separated by commas", path, lineno, tok,
                                 user ? "names or patterns" : "addresses, networks (ADDRESS/BITS) or patterns"); fclose (f); return -1; }
              snprintf (to, sizeof mb->crit_user, "%s", v);
            }
          if (got < 0)
            { builtin_error ("run: config %s:%d: a quote is not closed", path, lineno); fclose (f); return -1; }
          if (mb->crit_all && (mb->crit_user[0] || mb->crit_addr[0]))
            { builtin_error ("run: config %s:%d: Match all goes with no other criterion", path, lineno); fclose (f); return -1; }
          if (!mb->crit_all && !mb->crit_user[0] && !mb->crit_addr[0])
            { builtin_error ("run: config %s:%d: empty Match criteria", path, lineno); fclose (f); return -1; }
          continue;
        }
      /* `Subsystem NAME COMMAND...` is two or more tokens. COMMAND may be
         `internal-sftp` or a program path with arguments. */
      if ((p - keyw) == 9 && strncasecmp (keyw, "Subsystem", 9) == 0)
        {
          if (cur_match >= 0)
            { builtin_error ("run: config %s:%d: Subsystem is not allowed in a Match block", path, lineno); fclose (f); return -1; }
          char *rest = bsshd_trim (p);
          char *sp = rest;
          while (*sp && *sp != ' ' && *sp != '\t')
            sp++;
          if (sp == rest)
            { builtin_error ("run: config %s:%d: Subsystem needs a name and a command", path, lineno); fclose (f); return -1; }
          size_t nlen = (size_t) (sp - rest);
          if (nlen >= sizeof g_subsys[0].name)
            { builtin_error ("run: config %s:%d: Subsystem name too long", path, lineno); fclose (f); return -1; }
          char name[sizeof g_subsys[0].name];
          memcpy (name, rest, nlen);
          name[nlen] = '\0';
          char *cmd = bsshd_trim (sp);
          if (!*cmd)
            { builtin_error ("run: config %s:%d: Subsystem %s needs a command", path, lineno, name); fclose (f); return -1; }
          if (strlen (cmd) >= sizeof g_subsys[0].command)
            { builtin_error ("run: config %s:%d: Subsystem command too long", path, lineno); fclose (f); return -1; }
          int slot = 0;
          while (slot < g_n_subsys && strcmp (g_subsys[slot].name, name))
            slot++;
          if (slot < g_n_subsys)
            continue;                /* the first one counts */
          if (g_n_subsys >= BSSHD_MAX_SUBSYS)
            { builtin_error ("run: config %s:%d: too many Subsystem lines", path, lineno); fclose (f); return -1; }
          g_n_subsys++;
          snprintf (g_subsys[slot].name, sizeof g_subsys[slot].name, "%s", name);
          snprintf (g_subsys[slot].command, sizeof g_subsys[slot].command, "%s", cmd);
          g_subsys[slot].internal_sftp = bsshd_command_is_internal_sftp (cmd);
          continue;
        }
      if (*p)
        *p++ = '\0';
      p = bsshd_trim (p);
      if (*p == '=')
        p = bsshd_trim (p + 1);
      char *value = "";
      if (bsshd_config_word (&p, &value) < 0)
        { builtin_error ("run: config %s:%d: a quote is not closed", path, lineno); fclose (f); return -1; }
      if (!*value)
        { builtin_error ("run: config %s:%d: missing value for %s", path, lineno, keyw); fclose (f); return -1; }

      /* Inside a Match block, only the per-connection-overridable directives are
         allowed (others apply process-wide and would leak out of the block). */
      if (cur_match >= 0
          && strcasecmp (keyw, "PermitRootLogin") && strcasecmp (keyw, "AllowTcpForwarding")
          && strcasecmp (keyw, "AllowAgentForwarding") && strcasecmp (keyw, "PermitTTY"))
        { builtin_error ("run: config %s:%d: %s not allowed in a Match block (only PermitRootLogin/AllowTcpForwarding/AllowAgentForwarding/PermitTTY)", path, lineno, keyw); fclose (f); return -1; }

      unsigned *seen = cur_match >= 0 ? &g_match[cur_match].seen : &g_config_seen;
      size_t which = 0, singles = sizeof bsshd_single / sizeof *bsshd_single;
      while (which < singles && strcasecmp (keyw, bsshd_single[which])) which++;
      if (p[strspn (p, " \t")] && strcasecmp (keyw, "Include"))
        builtin_warning ("run: config %s:%d: only the first value of %s is used", path, lineno, keyw);
      /* Cut short, a value would say something else. The lists of algorithms
         have room for all that fits into a line. */
      if (strlen (value) >= (!strcasecmp (keyw, "AcceptEnv") ? sizeof g_acceptenv[0]
                             : !strcasecmp (keyw, "Banner") ? sizeof g_banner_path
                             : sizeof g_hostkeys[0]))
        { builtin_error ("run: config %s:%d: the value of %s is too long", path, lineno, keyw); fclose (f); return -1; }
      if (which < singles)
        {
          if (*seen & 1u << which) continue;
          *seen |= 1u << which;
        }

      if (!strcasecmp (keyw, "ListenAddress"))
        *addr = strdup (value);
      else if (!strcasecmp (keyw, "Port"))
        *port = strdup (value);
      else if (!strcasecmp (keyw, "HostKey"))
        {
          /* Accumulate for rotation/multi-algorithm; *key tracks the last for
             the -k-less resolve + lazy-gen path. */
          if (g_n_hostkeys == BSSHD_MAX_HOSTKEYS)
            {
              builtin_warning ("run: config %s:%d: %s is not used, only the first %d host keys are",
                               path, lineno, value, BSSHD_MAX_HOSTKEYS);
              continue;
            }
          snprintf (g_hostkeys[g_n_hostkeys++], sizeof g_hostkeys[0], "%s", value);
          *key = strdup (value); if (key_explicit) *key_explicit = 1;
        }
      else if (!strcasecmp (keyw, "AuthorizedKeysFile"))
        {
          if (strchr (value, '%'))
            builtin_warning ("run: config %s:%d: %% in AuthorizedKeysFile is not replaced", path, lineno);
          /* What is no regular file holds no key. */
          if (!strcasecmp (value, "none")) value = "/dev/null";
          setenv ("BASHSSHD_AUTHORIZED_KEYS", value, 1);
          free (g_keys_of_file);
          g_keys_of_file = strdup (value);
        }
      else if (!strcasecmp (keyw, "PasswordAuthentication"))
        {
          int yes = 0;
          if (bsshd_config_bool (value, &yes) < 0)
            { builtin_error ("run: config %s:%d: PasswordAuthentication expects yes/no", path, lineno); fclose (f); return -1; }
          if (yes) *auth_methods |= BSSHD_AUTH_PASSWORD;
          else *auth_methods &= ~BSSHD_AUTH_PASSWORD;
        }
      else if (!strcasecmp (keyw, "PubkeyAuthentication"))
        {
          int yes = 0;
          if (bsshd_config_bool (value, &yes) < 0)
            { builtin_error ("run: config %s:%d: PubkeyAuthentication expects yes/no", path, lineno); fclose (f); return -1; }
          if (yes) *auth_methods |= BSSHD_AUTH_PUBLICKEY;
          else *auth_methods &= ~BSSHD_AUTH_PUBLICKEY;
        }
      else if (!strcasecmp (keyw, "AllowTcpForwarding"))
        {
          int v;
          if (!strcasecmp (value, "yes") || !strcasecmp (value, "all"))
            v = BSSHD_FWD_ALL;
          else if (!strcasecmp (value, "local"))
            v = BSSHD_FWD_LOCAL;
          else if (!strcasecmp (value, "remote"))
            v = BSSHD_FWD_REMOTE;
          else if (!strcasecmp (value, "no"))
            v = 0;
          else
            { builtin_error ("run: config %s:%d: AllowTcpForwarding expects yes/no/local/remote/all", path, lineno); fclose (f); return -1; }
          if (cur_match >= 0) g_match[cur_match].ov_allow_fwd = v; else *allow_forwarding = v;
        }
      else if (!strcasecmp (keyw, "GatewayPorts"))
        {
          int yes = 0;
          if (!strcasecmp (value, "clientspecified"))
            g_gateway_ports = BSSHD_GW_CLIENT;
          else if (bsshd_config_bool (value, &yes) == 0)
            g_gateway_ports = yes ? BSSHD_GW_YES : BSSHD_GW_NO;
          else
            { builtin_error ("run: config %s:%d: GatewayPorts expects yes/no/clientspecified", path, lineno); fclose (f); return -1; }
        }
      else if (!strcasecmp (keyw, "AllowAgentForwarding"))
        {
          int yes = 0;
          if (bsshd_config_bool (value, &yes) < 0)
            { builtin_error ("run: config %s:%d: AllowAgentForwarding expects yes/no", path, lineno); fclose (f); return -1; }
          if (cur_match >= 0) g_match[cur_match].ov_allow_agent = yes; else *allow_agent_forwarding = yes;
        }
      else if (!strcasecmp (keyw, "AcceptEnv"))
        {
          /* One pattern per line (the parser captures a single token); repeat
             the directive to allow several. fnmatch globs like `LC_*` work. */
          if (g_n_acceptenv >= BSSHD_MAX_ACCEPTENV)
            { builtin_error ("run: config %s:%d: too many AcceptEnv patterns", path, lineno); fclose (f); return -1; }
          snprintf (g_acceptenv[g_n_acceptenv], sizeof g_acceptenv[0], "%s", value);
          g_n_acceptenv++;
        }
      /* F06 item 5: crypto allow-lists. The value is one comma-separated token
         (no spaces), like OpenSSH's `Ciphers a,b,c`. Validation is deferred to
         ssh_bind_options_set at bind time (fail-closed there). */
      else if (!strcasecmp (keyw, "Ciphers"))
        snprintf (g_ssh_ciphers, sizeof g_ssh_ciphers, "%s", value);
      else if (!strcasecmp (keyw, "MACs"))
        snprintf (g_ssh_macs, sizeof g_ssh_macs, "%s", value);
      else if (!strcasecmp (keyw, "KexAlgorithms"))
        snprintf (g_ssh_kex, sizeof g_ssh_kex, "%s", value);
      else if (!strcasecmp (keyw, "RekeyLimit"))
        {
          /* `RekeyLimit <data>[K|M|G]` (single token; an optional time field is
             a documented follow-up — the parser captures one token). */
          char *endp = NULL;
          unsigned long long n = strtoull (value, &endp, 10);
          unsigned long long mul = 1;
          if (endp && *endp)
            { if (*endp == 'K' || *endp == 'k') mul = 1024ULL;
              else if (*endp == 'M' || *endp == 'm') mul = 1024ULL * 1024;
              else if (*endp == 'G' || *endp == 'g') mul = 1024ULL * 1024 * 1024;
              else { builtin_error ("run: config %s:%d: bad RekeyLimit: %s", path, lineno, value); fclose (f); return -1; } }
          g_ssh_rekey_data = (uint64_t) (n * mul);
        }
      /* F06 item 6a: security directives. */
      else if (!strcasecmp (keyw, "PermitRootLogin"))
        {
          int v;
          if (!strcasecmp (value, "yes")) v = 1;
          else if (!strcasecmp (value, "no")) v = 0;
          else if (!strcasecmp (value, "prohibit-password")
                   || !strcasecmp (value, "without-password")) v = 2;
          else { builtin_error ("run: config %s:%d: PermitRootLogin expects yes/no/prohibit-password", path, lineno); fclose (f); return -1; }
          if (cur_match >= 0) g_match[cur_match].ov_permit_root = v; else g_permit_root = v;
        }
      else if (!strcasecmp (keyw, "MaxAuthTries"))
        {
          char *endp = NULL;
          long n = strtol (value, &endp, 10);
          if (endp == value || *endp || n < 1)
            { builtin_error ("run: config %s:%d: MaxAuthTries expects a positive integer", path, lineno); fclose (f); return -1; }
          g_max_auth_tries = n;
        }
      else if (!strcasecmp (keyw, "PermitUserEnvironment"))
        snprintf (g_user_env, sizeof g_user_env, "%s", !strcasecmp (value, "no") ? ""
                  : !strcasecmp (value, "yes") ? "*" : value);
      else if (!strcasecmp (keyw, "MaxSessions"))
        {
          size_t digits = strspn (value, "0123456789");
          if (!digits || digits > 9 || value[digits])
            { builtin_error ("run: config %s:%d: MaxSessions expects a number", path, lineno); fclose (f); return -1; }
          g_max_sessions = atoi (value);
          if (g_max_sessions > 100)     /* BSSHD_MAX_LINK leaves room for no more */
            g_max_sessions = 100;
        }
      else if (!strcasecmp (keyw, "MaxStartups"))
        {
          if (bsshd_read_startups (value) < 0)
            { builtin_error ("run: config %s:%d: MaxStartups expects NUMBER or START:RATE:FULL", path, lineno); fclose (f); return -1; }
        }
      else if (!strcasecmp (keyw, "LoginGraceTime"))
        {
          /* Seconds; an explicit `s` suffix is accepted (OpenSSH's m/h forms are
             a documented follow-up — the parser captures one bare token). 0 = off. */
          char *endp = NULL;
          long n = strtol (value, &endp, 10);
          if (endp == value || (*endp && strcmp (endp, "s")) || n < 0)
            { builtin_error ("run: config %s:%d: LoginGraceTime expects seconds (>=0)", path, lineno); fclose (f); return -1; }
          g_login_grace_s = n;
        }
      else if (!strcasecmp (keyw, "PermitTTY"))
        {
          int yes = 0;
          if (bsshd_config_bool (value, &yes) < 0)
            { builtin_error ("run: config %s:%d: PermitTTY expects yes/no", path, lineno); fclose (f); return -1; }
          if (cur_match >= 0) g_match[cur_match].ov_permit_tty = yes; else g_permit_tty = yes;
        }
      else if (!strcasecmp (keyw, "Banner"))
        {
          if (!strcasecmp (value, "none")) g_banner_path[0] = '\0';
          else snprintf (g_banner_path, sizeof g_banner_path, "%s", value);
        }
      else if (!strcasecmp (keyw, "Include"))
        {
          /* Include glob — recurse (depth-capped), relative to the parent dir for
             non-absolute patterns. Threads the same out-params + shared globals;
             an included file is parsed at its own top level. The line may name
             several files. */
          if (depth >= BSSHD_INCLUDE_MAX_DEPTH)
            { builtin_error ("run: config %s:%d: Include goes too deep", path, lineno); fclose (f); return -1; }
          char dbuf[768];
          if (strlen (path) >= sizeof dbuf)
            { builtin_error ("run: config %s:%d: the path of this file is too long", path, lineno); fclose (f); return -1; }
          snprintf (dbuf, sizeof dbuf, "%s", path);
          char *d = strrchr (dbuf, '/'); if (d) *d = '\0'; else snprintf (dbuf, sizeof dbuf, ".");
          int got;
          do
            {
              char pat[2048];
              if (value[0] == '/') snprintf (pat, sizeof pat, "%s", value);
              else snprintf (pat, sizeof pat, "%s/%s", dbuf, value);
              glob_t g;
              /* In the order of their names, since the first value counts. */
              int found = glob (pat, 0, NULL, &g);
              if (found != 0 && found != GLOB_NOMATCH)
                { builtin_error ("run: config %s:%d: Include %s cannot be read", path, lineno, value); globfree (&g); fclose (f); return -1; }
              for (size_t i = 0; found == 0 && i < g.gl_pathc; i++)
                if (bsshd_apply_config (g.gl_pathv[i], addr, port, key, key_explicit,
                                        auth_methods, allow_forwarding, allow_agent_forwarding,
                                        depth + 1) < 0)
                  { globfree (&g); fclose (f); return -1; }
              globfree (&g);
            }
          while ((got = bsshd_config_word (&p, &value)) > 0);
          if (got < 0)
            { builtin_error ("run: config %s:%d: a quote is not closed", path, lineno); fclose (f); return -1; }
        }
      else
        { builtin_error ("run: config %s:%d: unsupported directive: %s", path, lineno, keyw); fclose (f); return -1; }
    }
  fclose (f);
  return 0;
}

/* All that a config file sets besides its caller's variables, as it was before
   any file was read (BSSHD_DEFAULTS), and as it is while a new file is read
   (BSSHD_IN_FORCE): when that fails it is put back, or restrictions of a Match
   block behind the bad line would be gone. */
enum { BSSHD_DEFAULTS, BSSHD_IN_FORCE };
static int
bsshd_config_keep (int which, int restore)
{
  static const struct { void *at; size_t size; } part[] = {
#define PART(x) { &x, sizeof x }
    PART (g_match), PART (g_n_match), PART (g_subsys), PART (g_n_subsys),
    PART (g_gateway_ports), PART (g_acceptenv), PART (g_n_acceptenv),
    PART (g_hostkeys), PART (g_n_hostkeys), PART (g_ssh_ciphers),
    PART (g_ssh_macs), PART (g_ssh_kex), PART (g_ssh_rekey_data),
    PART (g_permit_root), PART (g_permit_tty), PART (g_max_auth_tries),
    PART (g_login_grace_s), PART (g_banner_path), PART (g_startups),
    PART (g_user_env), PART (g_max_sessions)
#undef PART
  };
  static char *copies[2], *files[2];
  size_t total = 0, at = 0;
  for (size_t i = 0; i < sizeof part / sizeof *part; i++)
    total += part[i].size;
  if (!restore)
    {
      const char *now = getenv ("BASHSSHD_AUTHORIZED_KEYS");
      /* A second server in the same shell begins as the first did. */
      if (which == BSSHD_IN_FORCE || !copies[which] || !now
          || !g_keys_of_file || strcmp (now, g_keys_of_file))
        {
          char *file = now ? strdup (now) : NULL;
          if (now && !file) return -1;
          free (files[which]);
          files[which] = file;
        }
      if (!copies[which])
        {
          if (!(copies[which] = malloc (total))) return -1;
        }
      else if (which == BSSHD_DEFAULTS) return 0;
    }
  char *kept = copies[which];
  const char *keys = files[which];
  for (size_t i = 0; i < sizeof part / sizeof *part; at += part[i++].size)
    if (restore) memcpy (part[i].at, kept + at, part[i].size);
    else memcpy (kept + at, part[i].at, part[i].size);
  if (restore && keys) setenv ("BASHSSHD_AUTHORIZED_KEYS", keys, 1);
  else if (restore) unsetenv ("BASHSSHD_AUTHORIZED_KEYS");
  return 0;
}

/* What the command line says: it goes before the file, also after a reload. */
static struct {
  const char *addr, *port, *keys[BSSHD_MAX_HOSTKEYS];
  int n_keys, auth_methods, allow_forwarding, allow_agent_forwarding;
} g_cli;

/* Put together the defaults, the file at config_path if there is one, and the
   command line. Unless all of it was right nothing changes. */
static int
bsshd_read_settings (const char *config_path, const char *default_key,
                     const char **addr, const char **port, const char **key,
                     int *key_explicit, int *auth_methods,
                     int *allow_forwarding, int *allow_agent_forwarding)
{
  const char *new_addr = "127.0.0.1", *new_port = "22", *new_key = default_key;
  int explicit = 0, methods = BSSHD_AUTH_PUBLICKEY, forwarding = 0, agent = 0;
  if (bsshd_config_keep (BSSHD_IN_FORCE, 0) < 0)
    { builtin_error ("run: %s", strerror (errno)); return -1; }
  bsshd_config_keep (BSSHD_DEFAULTS, 1);
  int bad = config_path
            && bsshd_apply_config (config_path, &new_addr, &new_port, &new_key,
                                   &explicit, &methods, &forwarding, &agent, 0) < 0;
  if (g_cli.auth_methods) methods = g_cli.auth_methods;
  if (!bad && !(methods & (BSSHD_AUTH_PUBLICKEY | BSSHD_AUTH_PASSWORD)))
    {
      builtin_error ("run: config %s: at least one auth method must remain enabled", config_path);
      bad = 1;
    }
  if (bad)
    {
      bsshd_config_keep (BSSHD_IN_FORCE, 1);
      return -1;
    }
  /* Of two host keys of one kind the last is used. */
  for (int i = 0; i < g_cli.n_keys; i++)
    {
      new_key = g_cli.keys[i];
      explicit = 1;
      snprintf (g_hostkeys[g_n_hostkeys++], sizeof g_hostkeys[0], "%s", new_key);
    }
  *addr = g_cli.addr ? g_cli.addr : new_addr;
  *port = g_cli.port ? g_cli.port : new_port;
  *key = new_key;
  *key_explicit = explicit;
  *auth_methods = methods;
  *allow_forwarding = g_cli.allow_forwarding ? g_cli.allow_forwarding : forwarding;
  *allow_agent_forwarding = g_cli.allow_agent_forwarding || agent;
  return 0;
}

static void
bsshd_reload_config_if_requested (const char *config_path,
                                  const char **addr, const char **port,
                                  const char **key, int *key_explicit,
                                  int *auth_methods,
                                  int *allow_forwarding,
                                  int *allow_agent_forwarding)
{
  if (!reload_server)
    return;
  reload_server = 0;
  if (!config_path || !*config_path)
    {
      fprintf (stderr, "sshd: reload requested; no config file was supplied\n");
      return;
    }
  if (bsshd_read_settings (config_path, *key, addr, port, key, key_explicit,
                           auth_methods, allow_forwarding,
                           allow_agent_forwarding) < 0)
    fprintf (stderr, "sshd: reload of %s failed; keeping existing settings\n",
             config_path);
  else
    fprintf (stderr, "sshd: reloaded config %s\n", config_path);
}

static int run (WORD_LIST *args)
{
  g_authority_v2_encoding = 0;
  g_authority_v2_qualification = 0;
  /* Default host-key path is overridable via BASHSSHD_HOSTKEY in the
     environment.  Operators can still override per-invocation via -k
     (which also sets key_explicit so missing-key becomes an error
     matching OpenSSH/Dropbear refusal semantics).  The env override
     stays in the "default" treatment: a missing path triggers lazy
     auto-generation rather than refusal — see the missing-key branch
     below. */
  const char *env_default = getenv ("BASHSSHD_HOSTKEY");
  const char *addr, *port, *key, *w;
  const char *default_key = (env_default && *env_default)
                    ? env_default
                    : "/etc/bash-os/ssh/host_ed25519";
  const char *target_user = NULL;
  const char *config_path = NULL;
  bsshd_target_user target;
  memset (&target, 0, sizeof target);
  int once = 0, key_explicit;
  int allow_forwarding, allow_agent_forwarding, auth_methods;
  memset (&g_cli, 0, sizeof g_cli);
  long max_conn = 0;  /* 0 = unlimited */
  /* Per-IP auth-fail accounting (default 0/0/0 = disabled). */
  long auth_fail_max = 0, auth_fail_window_s = 60, auth_fail_cooldown_s = 300;
  while ((w = nw (&args)))
    {
      if ((!strcmp (w, "-a") || !strcmp (w, "--listen")) && args) g_cli.addr = nw (&args);
      else if (!strcmp (w, "-p") && args) g_cli.port = nw (&args);
      else if (!strcmp (w, "-k") && args)
        {
          /* Each -k after the first adds a host key, as repeated HostKey
             lines do, so one server can offer Ed25519, ECDSA and RSA. */
          if (g_cli.n_keys == BSSHD_MAX_HOSTKEYS)
            { builtin_error ("run: more than %d host keys", BSSHD_MAX_HOSTKEYS); return EX_USAGE; }
          g_cli.keys[g_cli.n_keys] = nw (&args);
          if (strlen (g_cli.keys[g_cli.n_keys++]) >= sizeof g_hostkeys[0])
            { builtin_error ("run: -k: the path is too long"); return EX_USAGE; }
        }
      else if ((!strcmp (w, "-F") || !strcmp (w, "--config")) && args)
        {
          if (config_path)
            { builtin_error ("run: one -F only; the file can have Include lines"); return EX_USAGE; }
          config_path = nw (&args);
        }
	      else if ((!strcmp (w, "-u") || !strcmp (w, "--user")) && args) target_user = nw (&args);
	      else if (!strcmp (w, "--encrypted")) ;   /* always so */
	      else if (!strcmp (w, "--authority-v2"))
	        g_authority_v2_encoding = BASHOS_AUTH_V2_STANDARD_PHC;
	      else if (!strcmp (w, "--authority-v2-legacy-hex"))
	        g_authority_v2_encoding = BASHOS_AUTH_V2_LEGACY_HEX;
	      else if (!strcmp (w, "--authority-v2-qualification"))
	        g_authority_v2_qualification = 1;
	      else if (!strcmp (w, "--allow-forwarding")) g_cli.allow_forwarding = BSSHD_FWD_ALL;
	      else if (!strcmp (w, "--allow-agent-forwarding")) g_cli.allow_agent_forwarding = 1;
	      else if (!strcmp (w, "--auth-method") && args)
	        {
	          const char *val = nw (&args);
	          if (bsshd_parse_auth_methods (val, &g_cli.auth_methods) < 0)
	            { builtin_error ("run: --auth-method expects publickey,password"); return EX_USAGE; }
	        }
	      else if (!strcmp (w, "--help") || !strcmp (w, "-h"))
	        {
	          puts ("run [-a ADDR] [-p PORT] [-k HOSTKEY] [-F CONFIG] [-u USER] [--once] [--max-conn N]");
	          puts ("    [--encrypted]");
	          puts ("    [--auth-method publickey[,password]]");
	          puts ("    [--authority-v2 | --authority-v2-legacy-hex] [--authority-v2-qualification]");
	          puts ("    Password authentication uses the kernel verifier without a flag whenever");
	          puts ("    /dev/bashos-auth-v2 exists; its refusal or error is final.");
	          puts ("    [--allow-forwarding] [--allow-agent-forwarding]");
	          puts ("    [--auth-fail-max N] [--auth-fail-window-sec SEC] [--auth-fail-cooldown-sec SEC]");
	          return EXECUTION_SUCCESS;
	        }
      else if (!strcmp (w, "--once")) once = 1;
      else if (!strcmp (w, "--max-conn") && args)
        {
          const char *val = nw (&args);
          char *end = NULL;
          max_conn = strtol (val, &end, 10);
          if (end == val || *end != '\0' || max_conn < 0)
            { builtin_error ("run: --max-conn requires a non-negative integer"); return EX_USAGE; }
        }
      else if (!strcmp (w, "--auth-fail-max") && args)
        {
          const char *val = nw (&args);
          char *end = NULL;
          auth_fail_max = strtol (val, &end, 10);
          if (end == val || *end != '\0' || auth_fail_max < 0)
            { builtin_error ("run: --auth-fail-max requires a non-negative integer"); return EX_USAGE; }
        }
      else if (!strcmp (w, "--auth-fail-window-sec") && args)
        {
          const char *val = nw (&args);
          char *end = NULL;
          auth_fail_window_s = strtol (val, &end, 10);
          if (end == val || *end != '\0' || auth_fail_window_s < 1)
            { builtin_error ("run: --auth-fail-window-sec requires a positive integer"); return EX_USAGE; }
        }
      else if (!strcmp (w, "--auth-fail-cooldown-sec") && args)
        {
          const char *val = nw (&args);
          char *end = NULL;
          auth_fail_cooldown_s = strtol (val, &end, 10);
          if (end == val || *end != '\0' || auth_fail_cooldown_s < 1)
            { builtin_error ("run: --auth-fail-cooldown-sec requires a positive integer"); return EX_USAGE; }
        }
      else { builtin_error ("run: unknown arg: %s", w); return EX_USAGE; }
    }
  if (bsshd_config_keep (BSSHD_DEFAULTS, 0) < 0)
    { builtin_error ("run: %s", strerror (errno)); return EXECUTION_FAILURE; }
  if (bsshd_read_settings (config_path, default_key, &addr, &port, &key,
                           &key_explicit, &auth_methods, &allow_forwarding,
                           &allow_agent_forwarding) < 0)
    return EX_USAGE;
  if (g_authority_v2_qualification && !g_authority_v2_encoding) {
    builtin_error ("run: --authority-v2-qualification requires --authority-v2");
    return EX_USAGE;
  }
  bsshd_route_latch ();
  if (target_user && target_user[0])
    {
      if (bsshd_fill_target_user (target_user, &target) < 0)
        { builtin_error ("run: user %s not found", target_user); return EXECUTION_FAILURE; }
    }
  /* OpenSSH/Dropbear refuse to start when an explicit -h/-r host key is missing.
   * Preserve that contract on the explicit-`-k` path so operator misconfig
   * is loud.  For the default path (built-in default OR BASHSSHD_HOSTKEY
   * env override), lazy auto-generate an Ed25519 host key on first start
   * so a fresh bash-os boot doesn't refuse without a manual
   * `sshd keygen` step.  */
  if (key && key[0])
    {
      struct stat st;
      if (stat (key, &st) < 0)
        {
          if (key_explicit)
            { builtin_error ("host key %s: %s (run `sshd keygen -f %s` first)",
                             key, strerror (errno), key); return EXECUTION_FAILURE; }
          if (bsshd_write_hostkey (key, "ed25519") < 0)
            { builtin_error ("host key %s: missing, and cannot be made: %s", key, strerror (errno));
              return EXECUTION_FAILURE; }
          fprintf (stderr, "sshd: made an Ed25519 host key at %s\n", key);
        }
      else if (!S_ISREG (st.st_mode))
        { builtin_error ("host key %s: not a regular file", key); return EXECUTION_FAILURE; }
      else if (bsshd_is_placeholder (key))
        {
          if (key_explicit)
            { builtin_error ("host key %s: written by an older version and not a key (run `sshd keygen -f %s`)",
                             key, key); return EXECUTION_FAILURE; }
          if (bsshd_write_hostkey (key, "ed25519") < 0)
            { builtin_error ("host key %s: %s", key, strerror (errno)); return EXECUTION_FAILURE; }
          fprintf (stderr, "sshd: made an Ed25519 host key at %s\n", key);
        }
      else if (st.st_mode & (S_IRWXG | S_IRWXO))
        fprintf (stderr, "sshd: warning: host key %s mode %04o is group/other-readable (chmod 600)\n",
                 key, (unsigned) (st.st_mode & 07777));
    }
#if BSSHD_HAVE_LIBSSH_SERVER
  return run_encrypted (addr, port, key, once, max_conn, auth_fail_max,
                        auth_fail_window_s, auth_fail_cooldown_s,
                        target.enabled ? &target : NULL, auth_methods,
                        allow_forwarding, allow_agent_forwarding, config_path);
#else
  builtin_error ("run: the ssh transport is not compiled in");
  return EXECUTION_FAILURE;
#endif
}

static int bsshd_read_pidfile (pid_t *pid)
{
  char path[512], buf[64];
  bsshd_pidfile_path (path, sizeof path);
  int fd = open (path, O_RDONLY);
  if (fd < 0)
    return -1;
  ssize_t n = read (fd, buf, sizeof buf - 1);
  close (fd);
  if (n <= 0)
    return -1;
  buf[n] = '\0';
  char *end = NULL;
  long v = strtol (buf, &end, 10);
  if (end == buf || v <= 0)
    return -1;
  *pid = (pid_t) v;
  return 0;
}

static int status_cmd (WORD_LIST *args)
{
  if (args && nw (&args))
    { builtin_error ("status"); return EX_USAGE; }
  pid_t pid;
  if (bsshd_read_pidfile (&pid) == 0 && kill (pid, 0) == 0)
    {
      printf ("running pid=%ld dir=%s\n", (long) pid, bsshd_runtime_dir ());
      return EXECUTION_SUCCESS;
    }
  printf ("stopped dir=%s\n", bsshd_runtime_dir ());
  return EXECUTION_FAILURE;
}

static int stop_cmd (WORD_LIST *args)
{
  if (args && nw (&args))
    { builtin_error ("stop"); return EX_USAGE; }
  pid_t pid;
  if (bsshd_read_pidfile (&pid) < 0)
    { builtin_error ("stop: no pidfile in %s", bsshd_runtime_dir ()); return EXECUTION_FAILURE; }
  if (kill (pid, SIGTERM) < 0)
    { builtin_error ("stop: pid %ld: %s", (long) pid, strerror (errno)); return EXECUTION_FAILURE; }
  return EXECUTION_SUCCESS;
}

static int reload_cmd (WORD_LIST *args)
{
  if (args && nw (&args))
    { builtin_error ("reload"); return EX_USAGE; }
  pid_t pid;
  if (bsshd_read_pidfile (&pid) < 0)
    { builtin_error ("reload: no pidfile in %s", bsshd_runtime_dir ()); return EXECUTION_FAILURE; }
  if (kill (pid, SIGHUP) < 0)
    { builtin_error ("reload: pid %ld: %s", (long) pid, strerror (errno)); return EXECUTION_FAILURE; }
  return EXECUTION_SUCCESS;
}

static int sessions_cmd (WORD_LIST *args)
{
  if (args && nw (&args))
    { builtin_error ("sessions"); return EX_USAGE; }
  char dir[512];
  snprintf (dir, sizeof dir, "%s/sessions", bsshd_runtime_dir ());
  DIR *d = opendir (dir);
  if (!d)
    return EXECUTION_SUCCESS;
  struct dirent *de;
  while ((de = readdir (d)) != NULL)
    {
      if (de->d_name[0] == '.')
        continue;
      char path[512];
      snprintf (path, sizeof path, "%s/%s", dir, de->d_name);
      FILE *f = fopen (path, "r");
      if (!f)
        continue;
      char line[256], id[80] = "", pid[40] = "", kind[40] = "", peer[80] = "", started[40] = "";
	      while (fgets (line, sizeof line, f))
	        {
	          line[strcspn (line, "\n")] = '\0';
	          if (!strncmp (line, "id=", 3)) snprintf (id, sizeof id, "%s", line + 3);
	          else if (!strncmp (line, "pid=", 4)) snprintf (pid, sizeof pid, "%s", line + 4);
          else if (!strncmp (line, "kind=", 5)) snprintf (kind, sizeof kind, "%s", line + 5);
          else if (!strncmp (line, "peer=", 5)) snprintf (peer, sizeof peer, "%s", line + 5);
          else if (!strncmp (line, "started=", 8)) snprintf (started, sizeof started, "%s", line + 8);
	        }
	      fclose (f);
	      if (pid[0])
	        {
	          char *end = NULL;
	          long v = strtol (pid, &end, 10);
	          if (end != pid && v > 0 && kill ((pid_t) v, 0) < 0 && errno == ESRCH)
	            {
	              unlink (path);
	              continue;
	            }
	        }
	      printf ("%s pid=%s kind=%s peer=%s started=%s\n",
	              id[0] ? id : de->d_name, pid, kind, peer, started);
    }
  closedir (d);
  return EXECUTION_SUCCESS;
}

static int kick_cmd (WORD_LIST *args)
{
  const char *id = nw (&args);
  if (!id || (args && nw (&args)))
    { builtin_error ("kick SESSION_ID"); return EX_USAGE; }
  char path[512];
  bsshd_session_path (id, path, sizeof path);
  FILE *f = fopen (path, "r");
  if (!f)
    { builtin_error ("kick: no such session: %s", id); return EXECUTION_FAILURE; }
  char line[256];
  pid_t pid = -1;
  while (fgets (line, sizeof line, f))
    if (!strncmp (line, "pid=", 4))
      {
        char *end = NULL;
        long v = strtol (line + 4, &end, 10);
        if (end != line + 4 && v > 0)
          pid = (pid_t) v;
        break;
      }
  fclose (f);
  if (pid <= 0)
    { builtin_error ("kick: malformed session: %s", id); return EXECUTION_FAILURE; }
  if (kill (pid, SIGTERM) < 0)
    { builtin_error ("kick: pid %ld: %s", (long) pid, strerror (errno)); return EXECUTION_FAILURE; }
  return EXECUTION_SUCCESS;
}

int sshd_builtin (WORD_LIST *list)
{
  if (!list) { builtin_usage (); return EX_USAGE; }
  const char *cmd = nw (&list);
  if (!strcmp (cmd, "keygen")) return keygen (list);
  if (!strcmp (cmd, "run")) return run (list);
  if (!strcmp (cmd, "status")) return status_cmd (list);
  if (!strcmp (cmd, "stop")) return stop_cmd (list);
  if (!strcmp (cmd, "sessions")) return sessions_cmd (list);
  if (!strcmp (cmd, "kick")) return kick_cmd (list);
  if (!strcmp (cmd, "reload")) return reload_cmd (list);
  builtin_error ("unknown verb: %s", cmd);
  return EX_USAGE;
}

char *sshd_doc[] = {
  "ssh server",
  "run [-a ADDR] [-p PORT] [-k HOSTKEY] [-F CONFIG] [-u USER] [--once] [--max-conn N]",
  "    [--encrypted]",
  "    [--auth-method publickey[,password]]",
  "    [--authority-v2 | --authority-v2-legacy-hex] [--authority-v2-qualification]",
  "    [--allow-forwarding] [--allow-agent-forwarding]",
  "    [--auth-fail-max N] [--auth-fail-window-sec SEC] [--auth-fail-cooldown-sec SEC]",
  "    -F/--config supports ListenAddress, Port, HostKey, AuthorizedKeysFile,",
  "    PasswordAuthentication, PubkeyAuthentication, AllowTcpForwarding,",
  "    GatewayPorts (no: ports of ssh -R only on loopback),",
  "    AllowAgentForwarding, Subsystem, AcceptEnv, Match, Include, Ciphers, MACs,",
  "    KexAlgorithms, RekeyLimit, PermitRootLogin, PermitTTY, Banner,",
  "    MaxAuthTries, LoginGraceTime, MaxStartups, MaxSessions and",
  "    PermitUserEnvironment.",
  "    Subsystem NAME COMMAND accepts an sftp request only when configured.",
  "    COMMAND internal-sftp is the built-in SFTP server; any other command",
  "    is executed. A subsystem with no matching line is refused.",
  "    --authority-v2 verifies passwords with the kernel's native verifier and",
  "    its pinned account records (--authority-v2-legacy-hex for trusted legacy",
  "    records; --authority-v2-qualification for the disposable test endpoint).",
  "    The same route is used without a flag whenever",
  "    /dev/bashos-auth-v2 exists. A refusal or error of that authority is",
  "    final: no other password check is tried.",
  "status | stop | reload | sessions | kick SESSION_ID",
  "    --auth-fail-max: after N connections with a refused login within SEC seconds,",
  "    refuse further connections from that address (IPv6: its /64) for the",
  "    cooldown. A login takes back only the failures of its own account.",
  "    Default off.",
  "    Default host-key path: /etc/bash-os/ssh/host_ed25519, overridable",
  "    via BASHSSHD_HOSTKEY in the environment.  Missing default-path key",
  "    is lazy auto-generated on first start (mode 0600, Ed25519).",
  "    -k may be repeated to offer several host keys (one per key type).",
  "    Missing explicit -k key still errors out per OpenSSH/Dropbear",
  "    convention; use `sshd keygen -f PATH` to pre-create.",
  "keygen [--encrypted] [-t ed25519|rsa|ecdsa] -f PATH",
  "    makes a host key, Ed25519, RSA 3072 or ECDSA P-256, and PATH.pub.",
  "    --encrypted has no effect, here and for run: the server always speaks SSH.",
  NULL
};
struct builtin sshd_struct = {
  "sshd", sshd_builtin, BUILTIN_ENABLED, sshd_doc,
  "sshd <verb> [args...]", 0
};
