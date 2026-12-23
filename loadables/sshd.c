/* SPDX-License-Identifier: MIT */
/* sshd.c - Phase 3 Stage 20 native command-stream server.
 *
 * This accepts the framed ssh protocol implemented by ssh.c and
 * executes remote commands, shells, forwarding, and SFTP requests. It is
 * deliberately loopback-oriented by default: wrappers bind 127.0.0.1 unless
 * the operator supplies an explicit listen address. OpenSSH-compatible
 * encrypted transport is provided by the vendored libssh server path.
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
#include <sys/syscall.h>
#include <netdb.h>
#include <fcntl.h>
#include <errno.h>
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

typedef struct {
  char forced_command[1024];
  int no_pty;
  int no_agent_forwarding;
  int no_port_forwarding;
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
 * IP are accepted+closed without entering handle_client. A
 * successful handshake clears the counter (the reset/allow path).
 * The table is bounded; when full, the least-recently-active entry
 * is evicted FIFO-style.
 *
 * Defaults: --auth-fail-max=0 means disabled (back-compat — existing
 * `sshd run` invocations are unaffected unless they opt in).
 * Capture is loopback-by-default (per the file docstring) so "per-IP"
 * is mostly per-source-IP for whichever loopback / LAN clients reach
 * the listener. */
#define BSSHD_FAIL_TBL_MAX 16
static struct {
  char ip[48];          /* INET6_ADDRSTRLEN=46 + slack */
  int fails;
  time_t window_start;  /* timestamp of first fail in the current window */
  time_t last_fail;     /* timestamp of most recent fail (for cooldown) */
  int blocked_logged;   /* one-shot diag flag to avoid spam */
} bsshd_fail_tbl[BSSHD_FAIL_TBL_MAX];
static size_t bsshd_fail_n;

static int bsshd_peer_to_str (const struct sockaddr_storage *sa,
                              char *out, size_t outsz)
{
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

static int bsshd_peer_blocked (int slot, long fail_max, long window_s,
                               long cooldown_s, time_t now)
{
  if (fail_max <= 0) return 0;  /* disabled */
  if (bsshd_fail_tbl[slot].fails < fail_max) return 0;
  /* Cooldown elapsed since last fail — reset/allow path. */
  if (cooldown_s > 0 && now - bsshd_fail_tbl[slot].last_fail >= cooldown_s) {
    bsshd_fail_tbl[slot].fails = 0;
    bsshd_fail_tbl[slot].window_start = 0;
    bsshd_fail_tbl[slot].last_fail = 0;
    bsshd_fail_tbl[slot].blocked_logged = 0;
    return 0;
  }
  /* Stale window without enough new fails — also reset. */
  if (window_s > 0 && now - bsshd_fail_tbl[slot].window_start > window_s
      && bsshd_fail_tbl[slot].fails < fail_max) {
    bsshd_fail_tbl[slot].fails = 0;
    bsshd_fail_tbl[slot].window_start = 0;
    bsshd_fail_tbl[slot].blocked_logged = 0;
    return 0;
  }
  (void) window_s;
  return 1;
}

static void bsshd_peer_record_fail (int slot, long window_s, time_t now)
{
  /* Roll the window forward if the previous window has elapsed. */
  if (window_s > 0
      && bsshd_fail_tbl[slot].fails > 0
      && now - bsshd_fail_tbl[slot].window_start > window_s) {
    bsshd_fail_tbl[slot].fails = 0;
    bsshd_fail_tbl[slot].window_start = 0;
  }
  if (bsshd_fail_tbl[slot].fails == 0)
    bsshd_fail_tbl[slot].window_start = now;
  bsshd_fail_tbl[slot].fails++;
  bsshd_fail_tbl[slot].last_fail = now;
}

static void bsshd_peer_clear (int slot)
{
  bsshd_fail_tbl[slot].fails = 0;
  bsshd_fail_tbl[slot].window_start = 0;
  bsshd_fail_tbl[slot].last_fail = 0;
  bsshd_fail_tbl[slot].blocked_logged = 0;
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

static void bsshd_reap_children (void)
{
  int st;
  while (waitpid (-1, &st, WNOHANG) > 0)
    ;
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

static int read_line_fd (int fd, char *buf, size_t sz)
{
  size_t n = 0;
  while (n + 1 < sz)
    {
      char c;
      ssize_t r = read (fd, &c, 1);
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) return -1;
      buf[n++] = c;
      if (c == '\n') break;
    }
  buf[n] = '\0';
  return 0;
}

static int read_exact_blob (int fd, blob *b, size_t want)
{
  char buf[8192];
  while (want)
    {
      size_t chunk = want < sizeof buf ? want : sizeof buf;
      ssize_t r = read (fd, buf, chunk);
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) return -1;
      if (blob_append (b, buf, (size_t) r) < 0) return -1;
      want -= (size_t) r;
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
static char g_ssh_ciphers[256];
static char g_ssh_macs[256];
static char g_ssh_kex[256];
static uint64_t g_ssh_rekey_data = 0;   /* bytes; 0 = unset */

/* F06 item 2: multiple HostKey directives (rotation / algorithm choice).
   libssh keeps one host key per algorithm; each is applied at bind. */
#define BSSHD_MAX_HOSTKEYS 8
static char g_hostkeys[BSSHD_MAX_HOSTKEYS][256];
static int  g_n_hostkeys = 0;

/* F06 item 6a: sshd_config security directives. Defaults match the existing
   (un-gated) behaviour so configs without these lines are unaffected. */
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
static long g_max_auth_tries = 0;  /* 0 = unlimited; >0 = per-connection cap */
static long g_login_grace_s = 0;   /* 0 = no pre-auth deadline; >0 = seconds */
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
   `Match user PAT | address CIDR | all` gates the directives that follow.
   Overrides use -1 = inherit the global baseline. Applied in the per-connection
   forked child (mutating the globals there is connection-local). v1 overrides
   PermitRootLogin/PermitTTY/AllowTcpForwarding/AllowAgentForwarding; auth-method
   directives in a Match block are not supported (they precede the user check). */
#define BSSHD_MAX_MATCH 16
struct bsshd_match_block {
  int  crit_all;
  char crit_user[64];   /* fnmatch pattern; "" = no user criterion */
  char crit_addr[64];   /* IP or v4 CIDR; "" = no address criterion */
  int  ov_permit_root;  /* -1 inherit; else 0/1/2 */
  int  ov_permit_tty;   /* -1 inherit; else 0/1 */
  int  ov_allow_fwd;    /* -1 inherit; else 0/1 */
  int  ov_allow_agent;  /* -1 inherit; else 0/1 */
};
static struct bsshd_match_block g_match[BSSHD_MAX_MATCH];
static int g_n_match = 0;

/* True if `ip` is inside `cidr` (exact match, or a.b.c.d/N IPv4 prefix; IPv6
   exact-match only). */
static int
bsshd_addr_in_cidr (const char *ip, const char *cidr)
{
  if (!ip || !cidr) return 0;
  const char *slash = strchr (cidr, '/');
  if (!slash) return strcmp (ip, cidr) == 0;          /* bare addr → exact */
  char net[64]; size_t nl = (size_t) (slash - cidr);
  if (nl >= sizeof net) return 0;
  memcpy (net, cidr, nl); net[nl] = '\0';
  int bits = atoi (slash + 1);
  struct in_addr a, n;
  if (inet_pton (AF_INET, ip, &a) == 1 && inet_pton (AF_INET, net, &n) == 1)
    {
      if (bits < 0 || bits > 32) return 0;
      uint32_t mask = bits ? htonl (0xffffffffu << (32 - bits)) : 0;
      return (a.s_addr & mask) == (n.s_addr & mask);
    }
  return 0;   /* non-v4 CIDR unsupported → no match */
}

/* Apply matching Match blocks' overrides to the per-connection effective config. */
static void
bsshd_match_apply (const char *peer_ip, const char *user,
                   int *permit_root, int *permit_tty, int *allow_fwd, int *allow_agent)
{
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
            { if (!user || !user[0] || fnmatch (mb->crit_user, user, 0) != 0) matched = 0; }
          if (matched && mb->crit_addr[0])
            { if (!peer_ip || !peer_ip[0] || !bsshd_addr_in_cidr (peer_ip, mb->crit_addr)) matched = 0; }
          if (!mb->crit_user[0] && !mb->crit_addr[0]) matched = 0;
        }
      if (!matched) continue;
      if (mb->ov_permit_root >= 0) *permit_root = mb->ov_permit_root;
      if (mb->ov_permit_tty  >= 0) *permit_tty  = mb->ov_permit_tty;
      if (mb->ov_allow_fwd   >= 0) *allow_fwd   = mb->ov_allow_fwd;
      if (mb->ov_allow_agent >= 0) *allow_agent = mb->ov_allow_agent;
    }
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
      if (ip && iplen)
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

/* Build the command child's environment as an explicit envp and exec it.
   NB: in this static-musl bash a forked child's setenv() does NOT reach a
   subsequent execl()/execve(environ) — the libssh exec child's USER/LOGNAME and
   the AcceptEnv session vars were silently dropped. So we construct envp by hand
   from the inherited environ (minus any name we override) plus the target login
   vars (when enabled) plus the accepted session vars, and execve with it. On
   success this never returns; on failure it returns and the caller _exit()s. */
extern char **environ;

static void bsshd_exec_child (const char *shell, const char *cmd,
                              const bsshd_target_user *target,
                              const char *xtra_n, const char *xtra_v)
{
  bsshd_session_child_signals ();
  /* names we set explicitly (skip the inherited copies to avoid duplicates) */
  const char *over[8 + BSSHD_MAX_SESSENV];
  int n_over = 0;
  int login = (target && target->enabled);
  if (login) { over[n_over++] = "USER"; over[n_over++] = "LOGNAME";
               over[n_over++] = "HOME"; over[n_over++] = "SHELL"; }
  if (xtra_n) over[n_over++] = xtra_n;
  if (g_ssh_have_conn)
    {
      over[n_over++] = "SSH_CLIENT";
      over[n_over++] = "SSH_CONNECTION";
    }
  for (int i = 0; i < g_n_sessenv; i++) over[n_over++] = g_sessenv_name[i];

  int base = 0; for (char **e = environ; e && *e; e++) base++;
  char **envp = calloc ((size_t) base + (size_t) n_over + 1, sizeof *envp);
  if (!envp) return;
  int n = 0;
  for (char **e = environ; e && *e; e++)
    {
      int skip = 0;
      for (int i = 0; i < n_over; i++)
        { size_t kl = strlen (over[i]);
          if (!strncmp (*e, over[i], kl) && (*e)[kl] == '=') { skip = 1; break; } }
      if (!skip) envp[n++] = *e;
    }
  /* append helper: "NAME=VALUE" */
#define BSSHD_ENVP_PUT(nm,vl) do { \
    const char *_nm = (nm), *_vl = (vl) ? (vl) : ""; \
    char *_s = malloc (strlen (_nm) + strlen (_vl) + 2); \
    if (_s) { sprintf (_s, "%s=%s", _nm, _vl); envp[n++] = _s; } } while (0)
  if (login)
    {
      BSSHD_ENVP_PUT ("USER", target->user.name);
      BSSHD_ENVP_PUT ("LOGNAME", target->user.name);
      BSSHD_ENVP_PUT ("HOME", target->user.home[0] ? target->user.home : "/");
      BSSHD_ENVP_PUT ("SHELL", target->user.shell[0] ? target->user.shell : "/bin/bash");
    }
  if (xtra_n) BSSHD_ENVP_PUT (xtra_n, xtra_v);
  if (g_ssh_have_conn)
    {
      BSSHD_ENVP_PUT ("SSH_CLIENT", g_ssh_client_env);
      BSSHD_ENVP_PUT ("SSH_CONNECTION", g_ssh_connection_env);
    }
  for (int i = 0; i < g_n_sessenv; i++)
    BSSHD_ENVP_PUT (g_sessenv_name[i], g_sessenv_val[i]);
#undef BSSHD_ENVP_PUT
  envp[n] = NULL;

  if (cmd)
    {
      char *av0[] = { (char *) shell, "-c", (char *) cmd, (char *) 0 };
      execve (shell, av0, envp);
      { char *av1[] = { (char *) "bash", "-c", (char *) cmd, (char *) 0 }; execve ("/bin/bash", av1, envp); }
      { char *av2[] = { (char *) "sh", "-c", (char *) cmd, (char *) 0 }; execve ("/bin/sh", av2, envp); }
    }
  else                                          /* cmd==NULL → interactive login shell */
    {
      char *av0[] = { (char *) shell, (char *) 0 };
      execve (shell, av0, envp);
      { char *av1[] = { (char *) "bash", (char *) 0 }; execve ("/bin/bash", av1, envp); }
      { char *av2[] = { (char *) "sh", (char *) 0 }; execve ("/bin/sh", av2, envp); }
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

/* Execute argv directly with the same explicit environment as a shell
   session. A subsystem binary speaks its protocol on stdin, so it must not
   be wrapped in the user's shell. */
static void
bsshd_exec_direct (char **argv, const bsshd_target_user *target)
{
  bsshd_session_child_signals ();
  const char *over[8 + BSSHD_MAX_SESSENV];
  int n_over = 0;
  int login = (target && target->enabled);
  if (login)
    {
      over[n_over++] = "USER";
      over[n_over++] = "LOGNAME";
      over[n_over++] = "HOME";
      over[n_over++] = "SHELL";
    }
  if (g_ssh_have_conn)
    {
      over[n_over++] = "SSH_CLIENT";
      over[n_over++] = "SSH_CONNECTION";
    }
  for (int i = 0; i < g_n_sessenv; i++)
    over[n_over++] = g_sessenv_name[i];

  int base = 0;
  for (char **e = environ; e && *e; e++)
    base++;
  char **envp = calloc ((size_t) base + (size_t) n_over + 1, sizeof *envp);
  if (!envp)
    return;
  int n = 0;
  for (char **e = environ; e && *e; e++)
    {
      int skip = 0;
      for (int i = 0; i < n_over; i++)
        {
          size_t kl = strlen (over[i]);
          if (!strncmp (*e, over[i], kl) && (*e)[kl] == '=')
            { skip = 1; break; }
        }
      if (!skip)
        envp[n++] = *e;
    }
#define BSSHD_ENVP_PUT(nm,vl) do { \
    const char *_nm = (nm), *_vl = (vl) ? (vl) : ""; \
    char *_s = malloc (strlen (_nm) + strlen (_vl) + 2); \
    if (_s) { sprintf (_s, "%s=%s", _nm, _vl); envp[n++] = _s; } } while (0)
  if (login)
    {
      BSSHD_ENVP_PUT ("USER", target->user.name);
      BSSHD_ENVP_PUT ("LOGNAME", target->user.name);
      BSSHD_ENVP_PUT ("HOME", target->user.home[0] ? target->user.home : "/");
      BSSHD_ENVP_PUT ("SHELL", target->user.shell[0] ? target->user.shell : "/bin/bash");
    }
  if (g_ssh_have_conn)
    {
      BSSHD_ENVP_PUT ("SSH_CLIENT", g_ssh_client_env);
      BSSHD_ENVP_PUT ("SSH_CONNECTION", g_ssh_connection_env);
    }
  for (int i = 0; i < g_n_sessenv; i++)
    BSSHD_ENVP_PUT (g_sessenv_name[i], g_sessenv_val[i]);
#undef BSSHD_ENVP_PUT
  envp[n] = NULL;
  execve (argv[0], argv, envp);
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
bsshd_listen_forward (const char *addr, int port, int *bound_port)
{
  char portbuf[32];
  snprintf (portbuf, sizeof portbuf, "%d", port);
  int fd = listen_tcp (addr && *addr ? addr : "127.0.0.1", portbuf);
  if (fd < 0)
    return -1;
  if (bound_port)
    {
      struct sockaddr_storage ss;
      socklen_t sl = sizeof ss;
      *bound_port = port;
      if (getsockname (fd, (struct sockaddr *) &ss, &sl) == 0)
        {
          if (ss.ss_family == AF_INET)
            *bound_port = ntohs (((struct sockaddr_in *) &ss)->sin_port);
          else if (ss.ss_family == AF_INET6)
            *bound_port = ntohs (((struct sockaddr_in6 *) &ss)->sin6_port);
        }
    }
  return fd;
}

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

static int handle_client (int fd, const bsshd_target_user *target)
{
  char line[256];
  size_t cmdlen = 0, inlen = 0;
  if (read_line_fd (fd, line, sizeof line) < 0 || strcmp (line, "BASHSSH1\n") != 0)
    return -1;
  while (read_line_fd (fd, line, sizeof line) == 0)
    {
      if (strcmp (line, "\n") == 0) break;
      if (sscanf (line, "cmd-len %zu", &cmdlen) == 1) continue;
      if (sscanf (line, "stdin-len %zu", &inlen) == 1) continue;
    }
  blob cmd = {0}, in = {0}, out = {0}, err = {0};
  int rc = 127;
  char inpath[64] = "";
  if (read_exact_blob (fd, &cmd, cmdlen) < 0 || read_exact_blob (fd, &in, inlen) < 0)
    goto done;
  if (in.n)
    {
      if (write_blob_temp (&in, inpath, sizeof inpath) < 0) goto done;
    }
  rc = run_local (cmd.p ? cmd.p : "", in.n ? inpath : NULL, target, &out, &err);

done:
  {
    char hdr[256];
    int hn = snprintf (hdr, sizeof hdr, "BASHSSH1-RESP\nrc %d\nstdout-len %zu\nstderr-len %zu\n\n",
                       rc, out.n, err.n);
    if (hn > 0 && (size_t) hn < sizeof hdr)
      {
        write_all (fd, hdr, (size_t) hn);
        write_all (fd, out.p ? out.p : "", out.n);
        write_all (fd, err.p ? err.p : "", err.n);
      }
  }
  if (inpath[0]) unlink (inpath);
  free (cmd.p); free (in.p); free (out.p); free (err.p);
  return 0;
}

/* Create each placeholder through its own descriptor, without following a
   symlink or truncating before the file has been verified and secured. */
static int
bsshd_write_placeholder_file (const char *path, const char *format, const char *type)
{
  int fd = open (path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat (fd, &st) < 0)
    { int saved = errno; close (fd); errno = saved; return -1; }
  if (!S_ISREG (st.st_mode))
    { close (fd); errno = EINVAL; return -1; }
  if (fchmod (fd, 0600) < 0 || ftruncate (fd, 0) < 0)
    { int saved = errno; close (fd); errno = saved; return -1; }
  FILE *f = fdopen (fd, "w");
  if (!f)
    { int saved = errno; close (fd); errno = saved; return -1; }
  if (fprintf (f, format, type) < 0)
    { int saved = errno ? errno : EIO; fclose (f); errno = saved; return -1; }
  if (fclose (f) < 0) return -1;
  return 0;
}

/* Both the private placeholder and its public sidecar are required. */
static int
bsshd_write_placeholder_key (const char *path, const char *type)
{
  if (!path || !*path) { errno = EINVAL; return -1; }
  char pub[512];
  int n = snprintf (pub, sizeof pub, "%s.pub", path);
  if (n <= 0 || (size_t) n >= sizeof pub) { errno = ENAMETOOLONG; return -1; }
  if (!type) type = "ed25519";
  if (bsshd_write_placeholder_file (path, "BASHSSHD-HOSTKEY %s\n", type) < 0)
    return -1;
  return bsshd_write_placeholder_file (pub, "sshd-%s AAAABASHOSHOSTKEY\n", type);
}

static int
bsshd_write_real_hostkey (const char *path, const char *type)
{
  /* The three host key types Debian's sshd creates at install time. */
  const char *kt_arg = "ed25519";
  const char *bits = NULL;
  if (type && *type && strcasecmp (type, "ed25519"))
    {
      if (!strcasecmp (type, "rsa"))
        kt_arg = "rsa", bits = "3072";
      else if (!strcasecmp (type, "ecdsa"))
        kt_arg = "ecdsa", bits = "256";
      else
        { errno = EINVAL; return -1; }
    }
  struct bsshd_child_guard guard;
  bsshd_child_guard_begin (&guard);
  pid_t pid = fork ();
  if (pid == 0)
    {
      bsshd_child_guard_child_end (&guard);
      int nullfd = open ("/dev/null", O_RDWR);
      if (nullfd >= 0)
        {
          dup2 (nullfd, STDIN_FILENO);
          dup2 (nullfd, STDOUT_FILENO);
          dup2 (nullfd, STDERR_FILENO);
          if (nullfd > STDERR_FILENO) close (nullfd);
        }
      if (bits)
        execlp ("ssh-keygen", "ssh-keygen", "-q", "-t", kt_arg, "-b", bits,
                "-N", "", "-f", path, (char *) NULL);
      else
        execlp ("ssh-keygen", "ssh-keygen", "-q", "-t", kt_arg,
                "-N", "", "-f", path, (char *) NULL);
      _exit (127);
    }
  if (pid > 0)
    {
      int st = 0;
      while (waitpid (pid, &st, 0) < 0 && errno == EINTR) ;
      bsshd_child_guard_parent_end (&guard);
      if (WIFEXITED (st) && WEXITSTATUS (st) == 0)
        { chmod (path, 0600); return 0; }
    }
  else
    bsshd_child_guard_parent_end (&guard);

#if BSSHD_HAVE_LIBSSH_SERVER
  if (bsshd_libssh_ensure_initialized () < 0)
    { errno = EIO; return -1; }
  enum ssh_keytypes_e kt = SSH_KEYTYPE_ED25519;
  int parameter = 0;
  if (!strcmp (kt_arg, "rsa"))
    kt = SSH_KEYTYPE_RSA, parameter = 3072;
  else if (!strcmp (kt_arg, "ecdsa"))
    kt = SSH_KEYTYPE_ECDSA_P256, parameter = 256;

  ssh_key key = NULL;
  int rc = ssh_pki_generate (kt, parameter, &key);
  if (rc != SSH_OK && key)
    SSH_KEY_FREE (key);
  if (rc != SSH_OK || !key)
    { errno = EIO; return -1; }
  rc = ssh_pki_export_privkey_file_format (key, NULL, NULL, NULL, path,
                                           SSH_FILE_FORMAT_OPENSSH);
  if (rc != SSH_OK)
    rc = ssh_pki_export_privkey_file_format (key, NULL, NULL, NULL, path,
                                             SSH_FILE_FORMAT_PEM);
  if (rc == SSH_OK)
    {
      chmod (path, 0600);
      char pub[512];
      int n = snprintf (pub, sizeof pub, "%s.pub", path);
      if (n > 0 && (size_t) n < sizeof pub)
        ssh_pki_export_pubkey_file (key, pub);
    }
  ssh_key_free (key);
  if (rc != SSH_OK)
    { errno = EIO; return -1; }
  return 0;
#else
  (void) path; (void) type;
  errno = ENOSYS;
  return -1;
#endif
}

static int keygen (WORD_LIST *args)
{
  const char *path = NULL, *type = "ed25519", *w;
  int encrypted = 0;
  while ((w = nw (&args)))
    {
      if ((!strcmp (w, "-f") || !strcmp (w, "-k")) && args) path = nw (&args);
      else if (!strcmp (w, "-t") && args) type = nw (&args);
      else if (!strcmp (w, "--encrypted")) encrypted = 1;
      else if (!path) path = w;
    }
  if (!path) { builtin_error ("keygen -f PATH"); return EX_USAGE; }
  if ((encrypted ? bsshd_write_real_hostkey (path, type)
                 : bsshd_write_placeholder_key (path, type)) < 0)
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

static char *
bsshd_next_ak_token (char **pp)
{
  char *p = *pp;
  while (*p == ' ' || *p == '\t') p++;
  if (!*p || *p == '\n')
    { *pp = p; return NULL; }
  char *start = p;
  int quote = 0, esc = 0;
  while (*p && *p != '\n')
    {
      if (esc)
        { esc = 0; p++; continue; }
      if (*p == '\\')
        { esc = 1; p++; continue; }
      if (*p == '"')
        { quote = !quote; p++; continue; }
      if (!quote && (*p == ' ' || *p == '\t'))
        break;
      p++;
    }
  if (*p)
    *p++ = '\0';
  *pp = p;
  return start;
}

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

static int
bsshd_from_allowed (const char *patterns, const char *peer)
{
  if (!patterns || !*patterns || !peer || !*peer)
    return 0;
  char buf[512];
  size_t length = strlen (patterns);
  if (length >= sizeof buf || patterns[0] == ',' ||
      patterns[length - 1] == ',' || strstr (patterns, ",,"))
    return 0;
  memcpy (buf, patterns, length + 1);
  int allowed = 0;
  char *save = NULL;
  for (char *tok = strtok_r (buf, ",", &save); tok; tok = strtok_r (NULL, ",", &save))
    {
      while (*tok == ' ' || *tok == '\t') tok++;
      int neg = 0;
      if (*tok == '!')
        { neg = 1; tok++; }
      if (!*tok) return 0;
      if (bsshd_host_pattern_match (tok, peer))
        {
          /* A matching exclusion vetoes every positive pattern, regardless
             of their order. Do not admit on a positive prefix of the list. */
          if (neg) return 0;
          allowed = 1;
        }
    }
  return allowed;
}

static int
bsshd_dequote_option_value (char *s)
{
  if (!s) return 0;
  if (*s != '"') return !strchr (s, '"') && !strchr (s, '\\');
  char *r = s + 1, *w = s;
  int esc = 0;
  while (*r)
    {
      if (esc)
        { *w++ = *r++; esc = 0; continue; }
      if (*r == '\\')
        { esc = 1; r++; continue; }
      if (*r == '"')
        {
          if (r[1]) return 0;
          *w = '\0';
          return 1;
        }
      *w++ = *r++;
    }
  return 0; /* Missing closing quote or trailing escape. */
}

static int
bsshd_apply_authorized_key_options (const char *optspec, const char *peer,
                                    bsshd_authz_options *opts)
{
  if (!optspec || !*optspec)
    return 1;
  char buf[2048];
  size_t length = strlen (optspec);
  if (length >= sizeof buf) return 0;
  memcpy (buf, optspec, length + 1);
  int command_seen = 0;
  char *p = buf;
  while (*p)
    {
      while (*p == ' ' || *p == '\t') p++;
      if (!*p || *p == ',') return 0;
      char *start = p;
      int quote = 0, esc = 0;
      while (*p)
        {
          if (esc)
            { esc = 0; p++; continue; }
          if (*p == '\\')
            { esc = 1; p++; continue; }
          if (*p == '"')
            { quote = !quote; p++; continue; }
          if (!quote && *p == ',')
            break;
          p++;
        }
      if (quote || esc) return 0;
      if (*p)
        {
          *p++ = '\0';
          if (!*p) return 0;
        }
      char *eq = strchr (start, '=');
      if (eq)
        *eq++ = '\0';
      if (!strcmp (start, "no-pty") && !eq)
        opts->no_pty = 1;
      else if (!strcmp (start, "no-agent-forwarding") && !eq)
        opts->no_agent_forwarding = 1;
      else if (!strcmp (start, "no-port-forwarding") && !eq)
        opts->no_port_forwarding = 1;
      else if (!strcmp (start, "command") && eq)
        {
          if (command_seen++ || !bsshd_dequote_option_value (eq) ||
              !*eq || strlen (eq) >= sizeof opts->forced_command) return 0;
          memcpy (opts->forced_command, eq, strlen (eq) + 1);
        }
      else if (!strcmp (start, "from") && eq)
        {
          if (!bsshd_dequote_option_value (eq) || !bsshd_from_allowed (eq, peer))
            return 0;
        }
      else
        {
          /* Keep the bounded subset fail-closed for unknown critical options.
             Options prefixed with no- are security restrictions; unknown ones
             could otherwise silently weaken an operator's authorized_keys line. */
          return 0;
        }
    }
  return 1;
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
              if (bsshd_apply_authorized_key_options (options, peer, &tmp))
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

/* OpenSSH StrictModes. The key file is a regular file, not group or world
   writable, owned by the user or (only when it lives under that user's home)
   by root. Each directory from the file up through the home, or through /
   when the file is outside the home, is owned by the user or root and is not
   group or world writable. A sticky directory such as /tmp may be writable
   by others. */
static int
bsshd_strictmodes_ok (const char *path, uid_t uid, const char *home)
{
  struct stat st;
  char canon[PATH_MAX];
  char home_canon[PATH_MAX];
  int have_home = 0;

  if (!path || stat (path, &st) < 0 || !S_ISREG (st.st_mode))
    return 0;
  if ((st.st_mode & 022) != 0)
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
      writable = (st.st_mode & 022) != 0;
      sticky = (st.st_mode & S_ISVTX) != 0;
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

static int
bsshd_shadow_phc (const char *user, char *out, size_t outsz)
{
  const char *path = getenv ("PHCLIB_SHADOW");
  if (!path || !*path)
    path = "/etc/shadow";
  FILE *f = fopen (path, "r");
  if (!f)
    return -1;
  char line[8192];
  int rc = -1;
  while (fgets (line, sizeof line, f))
    {
      char *save = NULL;
      char *name = strtok_r (line, ":\n", &save);
      char *phc = strtok_r (NULL, ":\n", &save);
      if (!name || !phc || strcmp (name, user) != 0)
        continue;
      if (phc[0] == '!' || phc[0] == '*' || phc[0] == '\0' || strlen (phc) >= outsz)
        break;
      snprintf (out, outsz, "%s", phc);
      rc = 0;
      break;
    }
  fclose (f);
  return rc;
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
bsshd_send_banner (ssh_session session)
{
  if (!g_banner_path[0])
    return;
  FILE *bf = fopen (g_banner_path, "r");
  if (!bf)
    return;
  char buf[4096];
  size_t n = fread (buf, 1, sizeof buf - 1, bf);
  fclose (bf);
  buf[n] = '\0';
  if (n == 0)
    return;
  ssh_string s = ssh_string_from_char (buf);
  if (s)
    {
      ssh_send_issue_banner (session, s);
      ssh_string_free (s);
    }
}

static int
bsshd_encrypted_auth (ssh_session session, const bsshd_target_user *target,
                      int auth_methods, const char *peer,
                      char *authed_user, size_t authed_user_sz,
                      bsshd_authz_options *authz, int *authed_by_password,
                      bsshd_target_user *verified_v2_target)
{
  int ssh_methods = 0;
  long tries = 0;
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
      /* The initial method-discovery request carries no credential. Advertise
         the configured methods without spending a password/key failure. */
      if (ssh_message_type (msg) == SSH_REQUEST_AUTH &&
          ssh_message_subtype (msg) == SSH_AUTH_METHOD_NONE)
        {
          ssh_message_auth_set_methods (msg, ssh_methods);
          ssh_message_reply_default (msg);
          ssh_message_free (msg);
          continue;
        }
      if (ssh_message_type (msg) == SSH_REQUEST_AUTH
          && ssh_message_subtype (msg) == SSH_AUTH_METHOD_PUBLICKEY)
        {
          if (!(auth_methods & BSSHD_AUTH_PUBLICKEY))
            {
              ssh_message_auth_set_methods (msg, ssh_methods);
              ssh_message_reply_default (msg);
              ssh_message_free (msg);
              continue;
            }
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
          if (ok && state == SSH_PUBLICKEY_STATE_VALID)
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
                bsshd_auth_password_allowed (target, user, password));
          if (ok)
            {
              if (authed_user && authed_user_sz)
                snprintf (authed_user, authed_user_sz, "%s", user ? user : "");
              if (authed_by_password)
                *authed_by_password = 1;
              fprintf (stderr, "sshd: accepted password for %s from %s\n",
                       user && *user ? user : "?",
                       peer && *peer ? peer : "?");
              ssh_message_auth_reply_success (msg, 0);
              ssh_message_free (msg);
              return 0;
            }
        }
      /* F06 item 6a: MaxAuthTries — count each genuinely failed auth request
         (the pubkey PK_OK probe and method-not-allowed paths `continue` above
         and never reach here). Drop the connection once the cap is hit. */
      if (g_max_auth_tries > 0 && ssh_message_type (msg) == SSH_REQUEST_AUTH
          && ++tries >= g_max_auth_tries)
        {
          ssh_message_reply_default (msg);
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
#define BSSHD_MAX_RFWD 16
#define BSSHD_MAX_RELAY 64
#define BSSHD_MAX_SESSIONS 10           /* at one time, as MaxSessions of sshd_config(5) */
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
      const char *requested = ssh_message_global_request_address (msg);
      const char *addr = requested ? requested : "127.0.0.1";
      int port = ssh_message_global_request_port (msg), lfd = -1;
      char *copy = NULL;
      if (g_fwd_allowed && g_n_rfwd < BSSHD_MAX_RFWD
          && (lfd = bsshd_listen_forward (addr, port, &port)) >= 0)
        copy = strdup (addr);
      if (!copy)
        {
          if (lfd >= 0)
            close (lfd);
          ssh_message_reply_default (msg);
          return 1;
        }
      bsshd_nonblocking (lfd);
      g_rfwd[g_n_rfwd].fd = lfd;
      g_rfwd[g_n_rfwd].addr = copy;
      g_rfwd[g_n_rfwd].port = port;
      g_n_rfwd++;
      ssh_message_global_request_reply_success (msg, (uint16_t) port);
      return 1;
    }
  if (type == SSH_REQUEST_GLOBAL
      && subtype == SSH_GLOBAL_REQUEST_CANCEL_TCPIP_FORWARD)
    {
      const char *addr = ssh_message_global_request_address (msg);
      int port = ssh_message_global_request_port (msg);
      for (int i = 0; i < g_n_rfwd; i++)
        if (addr && !strcmp (addr, g_rfwd[i].addr) && port == g_rfwd[i].port)
          {
            close (g_rfwd[i].fd);
            free (g_rfwd[i].addr);
            g_rfwd[i] = g_rfwd[--g_n_rfwd];
            ssh_message_global_request_reply_success (msg, 0);
            return 1;
          }
      ssh_message_reply_default (msg);
      return 1;
    }
  if (type == SSH_REQUEST_CHANNEL_OPEN && subtype == SSH_CHANNEL_DIRECT_TCPIP)
    {
      const char *dst = ssh_message_channel_request_open_destination (msg);
      int dport = ssh_message_channel_request_open_destination_port (msg);
      char portbuf[32];
      struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
      bsshd_link *l = g_fwd_allowed && bsshd_link_count (1) < BSSHD_MAX_RELAY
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

/* direct is 1 for a Subsystem command, which is exec'd as given, and 2 for
   internal-sftp, which runs in the child itself. Zero runs cmd through the
   user's shell, as an exec channel does. The descriptors of the other links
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
          if (argc < 1)
            _exit (127);
          if (direct == 2 || bsshd_debian_sftp_server (argv[0]))
            {
              bsshd_session_child_signals ();
              bsshd_close_from (3);
              sv.from = g_ssh_have_conn ? g_ssh_connection_env : "";
              sv_main (argc, argv);
            }
          bsshd_exec_direct (argv, target);
          _exit (127);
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

/* The session of L has its request: start it. CMD is NULL for a shell. */
static void
bsshd_link_start (bsshd_link *l, const char *cmd, const bsshd_target_user *target, int direct)
{
  int rc;

  if (l->agent.requested && !direct)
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
  const char *forced = authz && authz->forced_command[0] ? authz->forced_command : NULL;
  bsshd_link *l;

  if (forward)
    {
      *served = 1;
      return forward == 2;
    }
  if (type == SSH_REQUEST_CHANNEL_OPEN && subtype == SSH_CHANNEL_SESSION && bsshd_link_count (0) < BSSHD_MAX_SESSIONS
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
      l->pty = 1;
      ssh_message_channel_request_reply_success (msg);
      return 0;
    }
  else if (l->kind == LINK_SETUP && (subtype == SSH_CHANNEL_REQUEST_EXEC || subtype == SSH_CHANNEL_REQUEST_SHELL
                                     || subtype == SSH_CHANNEL_REQUEST_SUBSYSTEM))
    {
      const char *cmd = subtype == SSH_CHANNEL_REQUEST_EXEC ? ssh_message_channel_request_command (msg) : NULL;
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
          cmd = forced;
          direct = 0;
        }
      /* A shell needs a terminal, and a subsystem a Subsystem line: SFTP is not implicit. */
      if (cmd || (subtype == SSH_CHANNEL_REQUEST_SHELL && l->pty))
        {
          char *copy = cmd ? strdup (cmd) : NULL;
          ssh_message_channel_request_reply_success (msg);
          bsshd_link_start (l, cmd ? copy ? copy : "" : NULL, target, direct);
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
  g_fwd_allowed = allow_forwarding;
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
  int lfd = ssh_bind_get_fd (bind);
  while (!stop_server)
    {
      bsshd_reap_children ();
      int key_explicit = 1;
      bsshd_reload_config_if_requested (config_path, &addr, &port, &key,
                                        &key_explicit, &auth_methods,
                                        &allow_forwarding,
                                        &allow_agent_forwarding);
      if (max_conn > 0 && served >= max_conn)
        { fprintf (stderr, "sshd: reached --max-conn limit (%ld)\n", max_conn); break; }
      struct sockaddr_storage peer;
      socklen_t peer_len = sizeof peer;
      int cfd = accept4 (lfd, (struct sockaddr *) &peer, &peer_len, SOCK_CLOEXEC);
      if (cfd < 0 && errno == EINTR) continue;
      if (cfd < 0) break;

      int slot = -1;
      char peer_ip[48] = "";
      if (auth_fail_max > 0
          && bsshd_peer_to_str (&peer, peer_ip, sizeof peer_ip) == 0)
        {
          slot = bsshd_peer_slot (peer_ip);
          time_t now = time (NULL);
          if (bsshd_peer_blocked (slot, auth_fail_max, auth_fail_window_s,
                                  auth_fail_cooldown_s, now))
            {
              close (cfd);
              served++;
              if (once) break;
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
          served++;
          if (once) { result = EXECUTION_FAILURE; break; }
          continue;
        }
	      if (pid == 0)
	        {
	          bsshd_child_guard_child_end (&guard);
	          bsshd_install_default_term_handlers ();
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
      bsshd_child_guard_parent_end (&guard);
      served++;
      if (auth_fail_max > 0 && slot >= 0)
        bsshd_peer_clear (slot);
      if (once) break;
    }
  while (waitpid (-1, NULL, WNOHANG) > 0)
    ;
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
    {
      g_n_match = 0;   /* reset (covers reload); preserve across Include recursion */
      g_n_subsys = 0;
    }
  while (fgets (line, sizeof line, f))
    {
      lineno++;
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
          char *save = NULL;
          for (char *tok = strtok_r (crit, " \t", &save); tok; tok = strtok_r (NULL, " \t", &save))
            {
              if (!strcasecmp (tok, "all")) mb->crit_all = 1;
              else if (!strcasecmp (tok, "user"))
                { char *v = strtok_r (NULL, " \t", &save);
                  if (!v) { builtin_error ("run: config %s:%d: Match user needs a pattern", path, lineno); fclose (f); return -1; }
                  snprintf (mb->crit_user, sizeof mb->crit_user, "%s", v); }
              else if (!strcasecmp (tok, "address"))
                { char *v = strtok_r (NULL, " \t", &save);
                  if (!v) { builtin_error ("run: config %s:%d: Match address needs a CIDR/IP", path, lineno); fclose (f); return -1; }
                  snprintf (mb->crit_addr, sizeof mb->crit_addr, "%s", v); }
              else
                { builtin_error ("run: config %s:%d: unsupported Match criterion: %s (want all|user|address)", path, lineno, tok); fclose (f); return -1; }
            }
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
          int slot = -1;
          for (int i = 0; i < g_n_subsys; i++)
            if (strcmp (g_subsys[i].name, name) == 0)
              slot = i;
          if (slot < 0)
            {
              if (g_n_subsys >= BSSHD_MAX_SUBSYS)
                { builtin_error ("run: config %s:%d: too many Subsystem lines", path, lineno); fclose (f); return -1; }
              slot = g_n_subsys++;
            }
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
      if ((*p == '"' || *p == '\'') && p[strlen (p) - 1] == *p)
        {
          char quote = *p++;
          char *end = strrchr (p, quote);
          if (end) *end = '\0';
        }
      char *value = p;
      char *end = value;
      while (*end && *end != ' ' && *end != '\t')
        end++;
      *end = '\0';
      if (!*value)
        { builtin_error ("run: config %s:%d: missing value for %s", path, lineno, keyw); fclose (f); return -1; }

      /* Inside a Match block, only the per-connection-overridable directives are
         allowed (others apply process-wide and would leak out of the block). */
      if (cur_match >= 0
          && strcasecmp (keyw, "PermitRootLogin") && strcasecmp (keyw, "AllowTcpForwarding")
          && strcasecmp (keyw, "AllowAgentForwarding") && strcasecmp (keyw, "PermitTTY"))
        { builtin_error ("run: config %s:%d: %s not allowed in a Match block (only PermitRootLogin/AllowTcpForwarding/AllowAgentForwarding/PermitTTY)", path, lineno, keyw); fclose (f); return -1; }

      if (!strcasecmp (keyw, "ListenAddress"))
        *addr = strdup (value);
      else if (!strcasecmp (keyw, "Port"))
        *port = strdup (value);
      else if (!strcasecmp (keyw, "HostKey"))
        {
          /* Accumulate for rotation/multi-algorithm; *key tracks the last for
             the -k-less resolve + lazy-gen path. */
          if (g_n_hostkeys < BSSHD_MAX_HOSTKEYS)
            snprintf (g_hostkeys[g_n_hostkeys++], sizeof g_hostkeys[0], "%s", value);
          *key = strdup (value); if (key_explicit) *key_explicit = 1;
        }
      else if (!strcasecmp (keyw, "AuthorizedKeysFile"))
        setenv ("BASHSSHD_AUTHORIZED_KEYS", value, 1);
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
          if (!strcasecmp (value, "yes") || !strcasecmp (value, "all") ||
              !strcasecmp (value, "local") || !strcasecmp (value, "remote"))
            v = 1;
          else if (!strcasecmp (value, "no"))
            v = 0;
          else
            { builtin_error ("run: config %s:%d: AllowTcpForwarding expects yes/no/local/remote/all", path, lineno); fclose (f); return -1; }
          if (cur_match >= 0) g_match[cur_match].ov_allow_fwd = v; else *allow_forwarding = v;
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
             an included file is parsed at its own top level. */
          if (depth < BSSHD_INCLUDE_MAX_DEPTH)
            {
              char dbuf[768]; snprintf (dbuf, sizeof dbuf, "%s", path);
              char *d = strrchr (dbuf, '/'); if (d) *d = '\0'; else snprintf (dbuf, sizeof dbuf, ".");
              char pat[1024];
              if (value[0] == '/') snprintf (pat, sizeof pat, "%s", value);
              else snprintf (pat, sizeof pat, "%s/%s", dbuf, value);
              glob_t g;
              if (glob (pat, GLOB_NOSORT, NULL, &g) == 0)
                for (size_t i = 0; i < g.gl_pathc; i++)
                  if (bsshd_apply_config (g.gl_pathv[i], addr, port, key, key_explicit,
                                          auth_methods, allow_forwarding, allow_agent_forwarding,
                                          depth + 1) < 0)
                    { globfree (&g); fclose (f); return -1; }
              globfree (&g);
            }
        }
      else
        { builtin_error ("run: config %s:%d: unsupported directive: %s", path, lineno, keyw); fclose (f); return -1; }
    }
  fclose (f);
  if ((*auth_methods & (BSSHD_AUTH_PUBLICKEY | BSSHD_AUTH_PASSWORD)) == 0)
    {
      builtin_error ("run: config %s: at least one auth method must remain enabled", path);
      return -1;
    }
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
  const char *new_addr = *addr;
  const char *new_port = *port;
  const char *new_key = *key;
  int new_key_explicit = key_explicit ? *key_explicit : 0;
  int new_auth_methods = auth_methods ? *auth_methods : 0;
  int new_allow_forwarding = allow_forwarding ? *allow_forwarding : 0;
  int new_allow_agent_forwarding = allow_agent_forwarding ? *allow_agent_forwarding : 0;
  if (bsshd_apply_config (config_path, &new_addr, &new_port, &new_key,
                          &new_key_explicit, &new_auth_methods,
                          &new_allow_forwarding,
                          &new_allow_agent_forwarding, 0) < 0)
    {
      fprintf (stderr, "sshd: reload of %s failed; keeping existing settings\n",
               config_path);
      return;
    }
  if (addr) *addr = new_addr;
  if (port) *port = new_port;
  if (key) *key = new_key;
  if (key_explicit) *key_explicit = new_key_explicit;
  if (auth_methods) *auth_methods = new_auth_methods;
  if (allow_forwarding) *allow_forwarding = new_allow_forwarding;
  if (allow_agent_forwarding) *allow_agent_forwarding = new_allow_agent_forwarding;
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
  const char *addr = "127.0.0.1", *port = "22", *w;
  const char *key = (env_default && *env_default)
                    ? env_default
                    : "/etc/bash-os/ssh/host_ed25519";
  const char *target_user = NULL;
  const char *config_path = NULL;
  bsshd_target_user target;
  memset (&target, 0, sizeof target);
  int once = 0, key_explicit = 0, encrypted = 0;
  int allow_forwarding = 0, allow_agent_forwarding = 0;
  int auth_methods = BSSHD_AUTH_PUBLICKEY;
  long max_conn = 0;  /* 0 = unlimited */
  /* Per-IP auth-fail accounting (default 0/0/0 = disabled). */
  long auth_fail_max = 0, auth_fail_window_s = 60, auth_fail_cooldown_s = 300;
  while ((w = nw (&args)))
    {
      if ((!strcmp (w, "-a") || !strcmp (w, "--listen")) && args) addr = nw (&args);
      else if (!strcmp (w, "-p") && args) port = nw (&args);
      else if (!strcmp (w, "-k") && args)
        {
          /* Each -k after the first adds a host key, as repeated HostKey
             lines do, so one server can offer Ed25519, ECDSA and RSA. */
          if (key_explicit && key && g_n_hostkeys < BSSHD_MAX_HOSTKEYS)
            snprintf (g_hostkeys[g_n_hostkeys++], sizeof g_hostkeys[0], "%s", key);
          key = nw (&args);
          key_explicit = 1;
        }
      else if ((!strcmp (w, "-F") || !strcmp (w, "--config")) && args)
        {
          const char *cfg = nw (&args);
          config_path = cfg;
          if (bsshd_apply_config (cfg, &addr, &port, &key, &key_explicit,
                                  &auth_methods, &allow_forwarding,
                                  &allow_agent_forwarding, 0) < 0)
            return EX_USAGE;
        }
	      else if ((!strcmp (w, "-u") || !strcmp (w, "--user")) && args) target_user = nw (&args);
	      else if (!strcmp (w, "--encrypted")) encrypted = 1;
	      else if (!strcmp (w, "--authority-v2"))
	        g_authority_v2_encoding = BASHOS_AUTH_V2_STANDARD_PHC;
	      else if (!strcmp (w, "--authority-v2-legacy-hex"))
	        g_authority_v2_encoding = BASHOS_AUTH_V2_LEGACY_HEX;
	      else if (!strcmp (w, "--authority-v2-qualification"))
	        g_authority_v2_qualification = 1;
	      else if (!strcmp (w, "--allow-forwarding")) allow_forwarding = 1;
	      else if (!strcmp (w, "--allow-agent-forwarding")) allow_agent_forwarding = 1;
	      else if (!strcmp (w, "--auth-method") && args)
	        {
	          const char *val = nw (&args);
	          if (bsshd_parse_auth_methods (val, &auth_methods) < 0)
	            { builtin_error ("run: --auth-method expects publickey,password"); return EX_USAGE; }
	        }
	      else if (!strcmp (w, "--help") || !strcmp (w, "-h"))
	        {
	          puts ("run [-a ADDR] [-p PORT] [-k HOSTKEY] [-F CONFIG] [-u USER] [--once] [--max-conn N]");
	          puts ("    [--encrypted]");
	          puts ("    [--auth-method publickey[,password]]");
	          puts ("    [--authority-v2 | --authority-v2-legacy-hex] [--authority-v2-qualification]");
	          puts ("    With --encrypted, password authentication uses the kernel verifier without a");
	          puts ("    flag whenever /dev/bashos-auth-v2 exists; its refusal or error is final.");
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
  if ((g_authority_v2_encoding && !encrypted) ||
      (g_authority_v2_qualification && !g_authority_v2_encoding)) {
    builtin_error ("run: versioned authority requires encrypted SSH and explicit --authority-v2");
    return EX_USAGE;
  }
  if (encrypted) bsshd_route_latch ();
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
   * `sshd keygen` step.  Encrypted mode writes a real libssh-readable
   * key; native mode keeps the historical placeholder shape.
   * If the lazy-gen itself fails (parent directory unwritable, etc.),
   * fall back to the prior warning-and-proceed posture for the native
   * listener.  Encrypted startup will still fail when libssh cannot load a
   * host key. */
  if (key && key[0])
    {
      struct stat st;
      if (stat (key, &st) < 0)
        {
          if (key_explicit)
            { builtin_error ("host key %s: %s (run `sshd keygen -f %s` first)",
                             key, strerror (errno), key); return EXECUTION_FAILURE; }
          if ((encrypted ? bsshd_write_real_hostkey (key, "ed25519")
                         : bsshd_write_placeholder_key (key, "ed25519")) == 0)
            fprintf (stderr, "sshd: auto-generated %s host key at %s\n",
                     encrypted ? "encrypted Ed25519" : "placeholder", key);
          else
            fprintf (stderr, "sshd: warning: default host key %s missing (auto-gen failed: %s); v1 transport remains plaintext per docs/SECURITY-SSH.md\n",
                     key, strerror (errno));
        }
      else if (!S_ISREG (st.st_mode))
        { builtin_error ("host key %s: not a regular file", key); return EXECUTION_FAILURE; }
      else if (st.st_mode & (S_IRWXG | S_IRWXO))
        fprintf (stderr, "sshd: warning: host key %s mode %04o is group/other-readable (chmod 600)\n",
                 key, (unsigned) (st.st_mode & 07777));
    }
  if (encrypted)
    {
#if BSSHD_HAVE_LIBSSH_SERVER
	      return run_encrypted (addr, port, key, once, max_conn,
	                            auth_fail_max, auth_fail_window_s,
	                            auth_fail_cooldown_s,
	                            target.enabled ? &target : NULL,
	                            auth_methods,
	                            allow_forwarding,
	                            allow_agent_forwarding,
	                            config_path);
#else
      builtin_error ("run: --encrypted requires the libssh server transport, which is not compiled in");
      return EXECUTION_FAILURE;
#endif
    }
  int lfd = listen_tcp (addr, port);
  if (lfd < 0) return EXECUTION_FAILURE;
  stop_server = 0;
  reload_server = 0;
  install_term_handlers ();
  bsshd_write_pidfile ();
  fprintf (stderr, "sshd listening addr=%s port=%s\n", addr, port);
  long served = 0;
  while (!stop_server)
    {
      bsshd_reap_children ();
      bsshd_reload_config_if_requested (config_path, &addr, &port, &key,
                                        &key_explicit, &auth_methods,
                                        &allow_forwarding,
                                        &allow_agent_forwarding);
      if (max_conn > 0 && served >= max_conn)
        { fprintf (stderr, "sshd: reached --max-conn limit (%ld)\n", max_conn); break; }
      struct sockaddr_storage peer;
      socklen_t peer_len = sizeof peer;
      int cfd = accept4 (lfd, (struct sockaddr *) &peer, &peer_len, SOCK_CLOEXEC);
      if (cfd < 0 && errno == EINTR) continue;
      if (cfd < 0) break;

      /* Per-IP auth-fail rate-limit pre-handshake gate. */
      int slot = -1;
      char peer_ip[48] = "";
      if (auth_fail_max > 0
          && bsshd_peer_to_str (&peer, peer_ip, sizeof peer_ip) == 0)
        {
          slot = bsshd_peer_slot (peer_ip);
          time_t now = time (NULL);
          if (bsshd_peer_blocked (slot, auth_fail_max, auth_fail_window_s,
                                  auth_fail_cooldown_s, now))
            {
              if (!bsshd_fail_tbl[slot].blocked_logged) {
                fprintf (stderr,
                         "sshd: rate-limited peer %s after %d failed attempts "
                         "(window %lds, cooldown %lds)\n",
                         peer_ip, bsshd_fail_tbl[slot].fails,
                         auth_fail_window_s, auth_fail_cooldown_s);
                bsshd_fail_tbl[slot].blocked_logged = 1;
              }
              close (cfd);
              served++;
              if (once) break;
              continue;
            }
        }

      struct bsshd_child_guard guard;
      bsshd_child_guard_begin (&guard);
      pid_t pid = fork ();
      if (pid < 0)
        {
          bsshd_child_guard_parent_end (&guard);
          close (cfd);
          served++;
          if (once) break;
          continue;
        }
	      if (pid == 0)
	        {
	          bsshd_child_guard_child_end (&guard);
	          bsshd_install_default_term_handlers ();
	          char sid[64], peer_label[64] = "";
          bsshd_peer_to_str (&peer, peer_label, sizeof peer_label);
          bsshd_record_ssh_connection (cfd);
          bsshd_session_record (sid, sizeof sid, "native", peer_label);
          int hc = handle_client (cfd, target.enabled ? &target : NULL);
          close (cfd);
          bsshd_session_remove (sid);
          _exit (hc < 0 ? 1 : 0);
        }
      bsshd_child_guard_parent_end (&guard);
      close (cfd);
      served++;

      /* Reset/allow path: clear on success; record on handshake fail. */
      if (auth_fail_max > 0 && slot >= 0)
        bsshd_peer_clear (slot);

      if (once) break;
    }
  close (lfd);
  while (waitpid (-1, NULL, WNOHANG) > 0)
    ;
  bsshd_unlink_pidfile ();
  return EXECUTION_SUCCESS;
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
  "sshd native command-stream server",
  "run [-a ADDR] [-p PORT] [-k HOSTKEY] [-F CONFIG] [-u USER] [--once] [--max-conn N]",
  "    [--encrypted]",
  "    [--auth-method publickey[,password]]",
  "    [--authority-v2 | --authority-v2-legacy-hex] [--authority-v2-qualification]",
  "    [--allow-forwarding] [--allow-agent-forwarding]",
  "    [--auth-fail-max N] [--auth-fail-window-sec SEC] [--auth-fail-cooldown-sec SEC]",
  "    -F/--config supports ListenAddress, Port, HostKey, AuthorizedKeysFile,",
  "    PasswordAuthentication, PubkeyAuthentication, AllowTcpForwarding,",
  "    AllowAgentForwarding, and Subsystem.",
  "    Subsystem NAME COMMAND accepts an sftp request only when configured.",
  "    COMMAND internal-sftp is the built-in SFTP server; any other command",
  "    is executed. A subsystem with no matching line is refused.",
  "    --authority-v2 verifies passwords with the kernel's native verifier and",
  "    its pinned account records (--authority-v2-legacy-hex for trusted legacy",
  "    records; --authority-v2-qualification for the disposable test endpoint).",
  "    With --encrypted the same route is used without a flag whenever",
  "    /dev/bashos-auth-v2 exists. A refusal or error of that authority is",
  "    final: no other password check is tried.",
  "status | stop | reload | sessions | kick SESSION_ID",
  "    Per-IP failed-handshake rate-limit: after N fails within SEC seconds,",
  "    refuse further connections from that IP for the cooldown. Default off.",
  "    Default host-key path: /etc/bash-os/ssh/host_ed25519, overridable",
  "    via BASHSSHD_HOSTKEY in the environment.  Missing default-path key",
  "    is lazy auto-generated on first start (mode 0600; encrypted uses Ed25519).",
  "    -k may be repeated to offer several host keys (one per key type).",
  "    Missing explicit -k key still errors out per OpenSSH/Dropbear",
  "    convention; use `sshd keygen -f PATH` to pre-create.",
  "keygen [--encrypted] [-t ed25519|rsa|ecdsa] -f PATH",
  "    --encrypted makes a real key: Ed25519, RSA 3072 or ECDSA P-256.",
  NULL
};
struct builtin sshd_struct = {
  "sshd", sshd_builtin, BUILTIN_ENABLED, sshd_doc,
  "sshd <verb> [args...]", 0
};
