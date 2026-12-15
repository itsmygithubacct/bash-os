/* SPDX-License-Identifier: MIT */
/* su.c - C-owned password prompt, PHC verify, and switch-user exec.
 *
 * This is the narrow bash-os su slice from the kernel-mediated secrets
 * authority plan: password bytes live in C-owned memory only, verification
 * reuses the local Argon2id PHC format, and the privilege transition is kept
 * inside the builtin instead of shell control flow.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>

#include "_monocypher_monocypher-ed25519.h"
#include "_bashauth_pwverify.h"
#include "_bashauth_cred_exec.h"
#include "_bashauth_passwd_lookup.h"
#include "_bashauth_secure_read.h"
#include "bashcred_privdrop.h"
#include "child-wait.h"
#include "loadables.h"
#include "auth-v2-client.h"
#include "authority-route.h"

#define BSU_MAX_PASSWORD 4096
#define BSU_LOCK_FAIL_MAX 5
#define BSU_LOCK_WINDOW 600
#define BSU_LOCK_DURATION 900
#define BSU_AUTH_IOC_MAGIC 0xBA
#define BSU_AUTH_DEV "/dev/bashos-auth"
#define BSU_AUTH_TOKEN_BYTES 32
#define BSU_AUTH_USER_BYTES 64
#define BSU_AUTH_TOKEN_SU 2

struct bsu_auth_token_req {
  unsigned int uid;
  unsigned int gid;
  unsigned int purpose;
  unsigned int expires_sec;
  unsigned char token[BSU_AUTH_TOKEN_BYTES];
  char user[BSU_AUTH_USER_BYTES];
  unsigned int flags;
  unsigned int reserved;
};

#define BSU_AUTH_IOC_MINT_TOKEN \
  _IOWR(BSU_AUTH_IOC_MAGIC, 0x08, struct bsu_auth_token_req)
#define BSU_AUTH_IOC_CONSUME_TOKEN \
  _IOW(BSU_AUTH_IOC_MAGIC, 0x09, struct bsu_auth_token_req)

typedef struct {
  unsigned int m, t, p;
  char salt_hex[129];
  char hash_hex[257];
} bsu_phc;

static void
bsu_wipe (void *p, size_t n)
{
  if (p && n) crypto_wipe (p, n);
}

static int
bsu_auth_fill_token_req (struct bsu_auth_token_req *req,
                         const bc_user_info *u)
{
  memset (req, 0, sizeof *req);
  req->uid = (unsigned int) u->uid;
  req->gid = (unsigned int) u->gid;
  req->purpose = BSU_AUTH_TOKEN_SU;
  strncpy (req->user, u->name, sizeof req->user - 1);
  return 0;
}

static int
bsu_consume_auth_token_fd (int fd, const bc_user_info *u,
                           const unsigned char token[BSU_AUTH_TOKEN_BYTES])
{
  struct bsu_auth_token_req req;
  bsu_auth_fill_token_req (&req, u);
  memcpy (req.token, token, BSU_AUTH_TOKEN_BYTES);
  int rc = ioctl (fd, BSU_AUTH_IOC_CONSUME_TOKEN, &req);
  bsu_wipe (&req, sizeof req);
  return rc;
}

static int
bsu_kernel_proof (const bc_user_info *u)
{
  int fd = open (BSU_AUTH_DEV, O_RDWR | O_CLOEXEC);
  if (fd < 0)
    {
      builtin_error ("kernel auth: %s: %s", BSU_AUTH_DEV, strerror (errno));
      return -1;
    }
  int fl = fcntl (fd, F_GETFD, 0);
  if (fl >= 0)
    (void) fcntl (fd, F_SETFD, fl | FD_CLOEXEC);

  struct bsu_auth_token_req req;
  bsu_auth_fill_token_req (&req, u);
  req.expires_sec = 5;
  if (ioctl (fd, BSU_AUTH_IOC_MINT_TOKEN, &req) < 0)
    {
      builtin_error ("kernel auth token mint failed: %s", strerror (errno));
      bsu_wipe (&req, sizeof req);
      close (fd);
      return -1;
    }

  if (bsu_consume_auth_token_fd (fd, u, req.token) < 0)
    {
      builtin_error ("kernel auth token rejected: %s", strerror (errno));
      bsu_wipe (&req, sizeof req);
      close (fd);
      return -1;
    }

  bsu_wipe (&req, sizeof req);
  close (fd);
  return 0;
}

static const char *
bsu_shadow_path (void)
{
  const char *path = getenv ("PHCLIB_SHADOW");
  if (!path || !*path) path = getenv ("SHADOW_FILE");
  if (!path || !*path) path = "/etc/shadow";
  return path;
}

static const char *
bsu_passwd_path (void)
{
  const char *path = getenv ("PHCLIB_PASSWD");
  if (!path || !*path) path = getenv ("PASSWD_FILE");
  if (!path || !*path) path = "/etc/passwd";
  return path;
}

static int
bsu_hexval (int c)
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static int
bsu_valid_user_name (const char *user)
{
  return bashos_valid_user_name (user);
}

static int
bsu_unhex (const char *hex, unsigned char *out, size_t outsz)
{
  size_t o = 0;
  int hi = -1;
  for (const char *p = hex; *p; p++)
    {
      int v = bsu_hexval ((unsigned char) *p);
      if (v < 0) return -1;
      if (hi < 0) { hi = v; continue; }
      if (o >= outsz) return -1;
      out[o++] = (unsigned char) ((hi << 4) | v);
      hi = -1;
    }
  return hi < 0 ? (int) o : -1;
}

static void
bsu_print_hex (const unsigned char *buf, size_t n, char *out)
{
  static const char d[] = "0123456789abcdef";
  for (size_t i = 0; i < n; i++)
    {
      out[i * 2] = d[(buf[i] >> 4) & 0xf];
      out[i * 2 + 1] = d[buf[i] & 0xf];
    }
  out[n * 2] = '\0';
}

static int
bsu_parse_phc (const char *phc, bsu_phc *out)
{
  if (!phc || strncmp (phc, "$argon2id$", 10) != 0) return -1;

  char *copy = strdup (phc);
  if (!copy) return -1;
  char *save = NULL;
  char *parts[6] = { 0 };
  int n = 0;
  for (char *tok = strtok_r (copy, "$", &save); tok && n < 6;
       tok = strtok_r (NULL, "$", &save))
    parts[n++] = tok;

  if (n != 5 || strcmp (parts[0], "argon2id") != 0 ||
      strcmp (parts[1], "v=19") != 0)
    { free (copy); return -1; }

  memset (out, 0, sizeof *out);
  char *psave = NULL;
  for (char *kv = strtok_r (parts[2], ",", &psave); kv;
       kv = strtok_r (NULL, ",", &psave))
    {
      if (strncmp (kv, "m=", 2) == 0) out->m = (unsigned int) strtoul (kv + 2, NULL, 10);
      else if (strncmp (kv, "t=", 2) == 0) out->t = (unsigned int) strtoul (kv + 2, NULL, 10);
      else if (strncmp (kv, "p=", 2) == 0) out->p = (unsigned int) strtoul (kv + 2, NULL, 10);
    }

  size_t sl = strlen (parts[3]), hl = strlen (parts[4]);
  if (out->m < 1024 || out->m > 262144 ||
      out->t < 1 || out->t > 10 ||
      out->p < 1 || out->p > 8 ||
      sl < 16 || sl > 128 || (sl & 1) ||
      hl < 32 || hl > 256 || (hl & 1))
    { free (copy); return -1; }

  strncpy (out->salt_hex, parts[3], sizeof out->salt_hex - 1);
  strncpy (out->hash_hex, parts[4], sizeof out->hash_hex - 1);
  free (copy);
  return 0;
}

static int
bsu_shadow_phc (const char *user, char *out, size_t outsz)
{
  int rc = bashos_read_shadow_phc (user, out, outsz);
  if (rc == -2)
    builtin_error ("%s is locked or has no password", user);
  else if (rc == -1)
    builtin_error ("no shadow entry for %s", user);
  return rc;
}

static int
bsu_user_uid_token (const char *user, char *out, size_t outsz)
{
  FILE *f = fopen (bsu_passwd_path (), "r");
  if (f)
    {
      char *line = NULL;
      size_t cap = 0;
      ssize_t n;
      while ((n = getline (&line, &cap, f)) > 0)
        {
          if (n && line[n - 1] == '\n') line[n - 1] = '\0';
          char *save = NULL;
          char *name = strtok_r (line, ":", &save);
          strtok_r (NULL, ":", &save);
          char *uid = strtok_r (NULL, ":", &save);
          if (name && uid && strcmp (name, user) == 0)
            {
              snprintf (out, outsz, "%s", uid);
              free (line);
              fclose (f);
              return 0;
            }
        }
      free (line);
      fclose (f);
    }

  size_t j = 0;
  for (const char *p = user; *p && j + 1 < outsz; p++)
    {
      unsigned char c = (unsigned char) *p;
      out[j++] = ((c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '_' || c == '-') ? (char) c : '_';
    }
  out[j] = '\0';
  return out[0] ? 0 : -1;
}

static const char *
bsu_lock_dir (void)
{
  const char *d = getenv ("BPW_LOCK_DIR");
  if (!d || !*d) d = "/run/login";
  return d;
}

static int
bsu_lock_path (const char *user, char *out, size_t outsz)
{
  char tok[64];
  if (bsu_user_uid_token (user, tok, sizeof tok) < 0) return -1;
  snprintf (out, outsz, "%s/fail.%s", bsu_lock_dir (), tok);
  return 0;
}

static void
bsu_read_lock_state (const char *path, int *count, long *last, long *locked_until)
{
  *count = 0;
  *last = 0;
  *locked_until = 0;
  FILE *f = fopen (path, "r");
  if (!f) return;
  char line[128];
  while (fgets (line, sizeof line, f))
    {
      if (strncmp (line, "COUNT=", 6) == 0) *count = atoi (line + 6);
      else if (strncmp (line, "LAST=", 5) == 0) *last = strtol (line + 5, NULL, 10);
      else if (strncmp (line, "LOCKED_UNTIL=", 13) == 0) *locked_until = strtol (line + 13, NULL, 10);
    }
  fclose (f);
}

static int
bsu_check_lockout (const char *user)
{
  char path[256];
  if (bsu_lock_path (user, path, sizeof path) < 0) return 0;
  int count;
  long last, locked_until;
  bsu_read_lock_state (path, &count, &last, &locked_until);
  (void) count;
  (void) last;
  long now = (long) time (NULL);
  if (locked_until > now)
    {
      builtin_error ("account locked; try again in %ld seconds", locked_until - now);
      return -1;
    }
  return 0;
}

static void
bsu_record_failure (const char *user)
{
  const char *dir = bsu_lock_dir ();
  if (mkdir (dir, 0700) < 0 && errno != EEXIST) return;
  char path[256], tmp[512];
  if (bsu_lock_path (user, path, sizeof path) < 0) return;
  int count;
  long last, locked_until;
  bsu_read_lock_state (path, &count, &last, &locked_until);
  long now = (long) time (NULL);
  if (now - last > BSU_LOCK_WINDOW) count = 0;
  count++;
  last = now;
  locked_until = (count >= BSU_LOCK_FAIL_MAX) ? now + BSU_LOCK_DURATION : 0;
  snprintf (tmp, sizeof tmp, "%s.tmp.%ld", path, (long) getpid ());
  int fd = open (tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) return;
  FILE *f = fdopen (fd, "w");
  if (!f) { close (fd); unlink (tmp); return; }
  fprintf (f, "COUNT=%d\nLAST=%ld\nLOCKED_UNTIL=%ld\n", count, last, locked_until);
  fflush (f);
  fsync (fd);
  fclose (f);
  rename (tmp, path);
}

static void
bsu_record_success (const char *user)
{
  char path[256];
  if (bsu_lock_path (user, path, sizeof path) == 0) unlink (path);
}

static int
bsu_verify_secret (const unsigned char *pw, size_t pw_len, const char *phc)
{
  int rc = bashos_verify_phc_secret (pw, pw_len, phc);
  if (rc < 0)
    builtin_error ("unsupported or malformed PHC string");
  return rc;
}

static void
bsu_free_password (unsigned char *buf)
{
  bashos_secure_free_password (buf);
}

static int
bsu_secure_read_password (const char *prompt, unsigned char **out, size_t *out_len)
{
  return bashos_secure_read_password (prompt, out, out_len);
}

static int
bsu_verify_user_interactive (const char *user)
{
  if (bsu_check_lockout (user) < 0) return 1;
  char phc[512];
  if (bsu_shadow_phc (user, phc, sizeof phc) != 0) return 2;
  unsigned char *pw = NULL;
  size_t pw_len = 0;
  if (bsu_secure_read_password ("Password: ", &pw, &pw_len) < 0)
    {
      bsu_wipe (phc, sizeof phc);
      builtin_error ("password read: %s", strerror (errno));
      return 2;
    }
  int r = bsu_verify_secret (pw, pw_len, phc);
  bsu_free_password (pw);
  bsu_wipe (phc, sizeof phc);
  if (r == 0) bsu_record_success (user);
  else if (r == 1) bsu_record_failure (user);
  return r == 0 ? 0 : (r == 1 ? 1 : 2);
}

/* authority-route.h: the versioned route for a caller other than uid 0.
   The kernel's native verifier compares the password with its own pinned
   record for the target and this task redeems the resulting one-use proof
   before any credential call. No shadow record is read and nothing is
   compared in this process. Returns 0 verified, 1 refused, 2 error. */
static int
bsu_verify_user_v2 (const bc_user_info *u)
{
  struct bashos_auth_v2_identity identity;
  unsigned char *pw = NULL;
  size_t pw_len = 0;
  int fd, rc, saved;
  if (bsu_check_lockout (u->name) < 0) return 1;
  if (bashos_v2_identity (&identity, BASHOS_AUTH_V2_SU, u->uid, u->gid, u->name,
                          BASHOS_AUTH_V2_STANDARD_PHC))
    {
      builtin_error ("versioned authority: target account cannot be named");
      return 2;
    }
  /* Open before prompting: a caller the node refuses types no password. */
  fd = bashos_v2_open (0);
  if (fd < 0)
    {
      builtin_error ("versioned authority: %s", bashos_route_strerror (errno));
      bashos_v2_wipe (&identity, sizeof identity);
      return 2;
    }
  if (bsu_secure_read_password ("Password: ", &pw, &pw_len) < 0)
    {
      builtin_error ("password read: %s", strerror (errno));
      close (fd);
      bashos_v2_wipe (&identity, sizeof identity);
      return 2;
    }
  rc = bashos_v2_verify_password (fd, pw, pw_len, &identity);
  saved = errno;
  bsu_free_password (pw);
  if (rc)
    {
      /* EACCES is the verifier's answer; anything else is a failed authority
         and must not count against the account. Both are final. */
      if (saved == EACCES) bsu_record_failure (u->name);
      else builtin_error ("versioned authority: %s", bashos_route_strerror (saved));
      close (fd);
      bashos_v2_wipe (&identity, sizeof identity);
      return saved == EACCES ? 1 : 2;
    }
  rc = bashos_v2_consume (fd, &identity);
  saved = errno;
  close (fd);
  bashos_v2_wipe (&identity, sizeof identity);
  if (rc)
    {
      builtin_error ("versioned authority: proof rejected: %s", bashos_route_strerror (saved));
      return 2;
    }
  bsu_record_success (u->name);
  return 0;
}

static int
bsu_close_fds (void)
{
#ifdef SYS_close_range
  if (syscall (SYS_close_range, 3U, ~0U, 0U) == 0) return 0;
#endif
  /* Enumerate actual descriptors, including ones above a lowered rlimit. */
  DIR *d = opendir ("/proc/self/fd");
  if (!d) return -1;
  for (;;)
    {
      /* A read error is not end-of-directory: executing now could leak any
         descriptors not yet visited. Ignore errno left by an earlier close. */
      errno = 0;
      struct dirent *ent = readdir (d);
      if (!ent)
        {
          int saved = errno;
          closedir (d);
          if (saved) { errno = saved; return -1; }
          return 0;
        }
      char *end;
      long fd = strtol (ent->d_name, &end, 10);
      if (*ent->d_name && !*end && fd >= 3 && fd != dirfd (d))
        close ((int) fd);
    }
}

#define BSU_WL_MAX 128
#define BSU_WL_BYTES 4096

/* Session options from the command line. Everything here is applied only
   in the owned child after authentication; nothing changes who may switch
   to whom. */
typedef struct {
  int login;                    /* -1 unset, 0 --no-login, 1 --login */
  int keep_env;                 /* --keep-env / --unsafe-keep-env */
  int preserve;                 /* -m/-p/--preserve-environment */
  int fast;                     /* -f/--fast */
  int pty;                      /* -P/--pty (refused) */
  const char *cmd;              /* -c/--command/--session-command */
  const char *shell;            /* -s/--shell */
  int use_gid, use_supp;        /* -g/--group, -G/--supp-group (root only) */
  gid_t gid;
  gid_t groups[BC_PD_GROUPS_MAX];
  int ngroups;
  const char *keep[BSU_WL_MAX]; /* -w/--whitelist-environment names */
  size_t nkeep;
  char wl_buf[BSU_WL_BYTES];
  size_t wl_used;
} bsu_opts;

static int
bsu_exec_user (const bc_user_info *u, const bsu_opts *o, int login_shell,
               int versioned)
{
  char err[BC_PD_ERR_MAX];
  /* On the versioned route the proof, when one is needed, was redeemed by
     bsu_verify_user_v2. The legacy mint is never attempted there. uid 0 has
     no password to verify, but a committed consumer still requires a genuine
     authority: a name that fails the checking opener stops the transition. */
  if (!versioned)
    {
      if (bsu_kernel_proof (u) < 0)
        return EXECUTION_FAILURE;
    }
  else if (getuid () == 0)
    {
      int authority = bashos_v2_open (0);
      if (authority < 0)
        {
          builtin_error ("versioned authority: %s", bashos_route_strerror (errno));
          return EXECUTION_FAILURE;
        }
      close (authority);
    }

  /* Load the TARGET user's full group membership (initgroups(3) semantics, as
     su(1)/login(1) and doas already do) so the dropped process carries
     supplementary groups such as `wheel`. The kernel PRIVCMD %group matcher reads
     the LIVE process credential, NOT /etc/group — so without this a wheel member
     silently fails a `%wheel NOPASSWD` sudo rule. This setgroups runs while
     still root, inside bc_privdrop_to_user. n_groups<=0 would otherwise
     collapse the drop to {primary gid} only (the historical su behavior). */
  gid_t groups[BC_PD_GROUPS_MAX];
  int n_groups = 0;
  gid_t gid = u->gid;
  if (o->use_gid || o->use_supp)
    {
      /* -g/-G, as util-linux: the named groups replace the supplementary
         list and -g (else the first -G) is the primary group. The parser
         refused these for a caller other than uid 0; check again here. */
      if (getuid () != 0)
        {
          builtin_error ("only root can specify alternative groups");
          return EXECUTION_FAILURE;
        }
      memcpy (groups, o->groups, (size_t) o->ngroups * sizeof groups[0]);
      n_groups = o->ngroups;
      gid = o->use_gid ? o->gid : o->groups[0];
    }
  else
    {
      (void) bc_load_supplementary_groups (u->name, groups, &n_groups, BC_PD_GROUPS_MAX);
      int already = 0;
      for (int i = 0; i < n_groups; i++)
        if (groups[i] == u->gid) { already = 1; break; }
      if (!already && n_groups < BC_PD_GROUPS_MAX)
        groups[n_groups++] = u->gid;
    }

  if (bc_privdrop_to_user (u->uid, gid, groups, n_groups, err, sizeof err) < 0)
    {
      builtin_error ("privdrop: %s", err[0] ? err : strerror (errno));
      return EXECUTION_FAILURE;
    }

  bashos_cred_exec_user ceu = { u->name, u->uid, gid, u->home, u->shell };
  bashos_cred_exec_env_policy wl;
  memset (&wl, 0, sizeof wl);
  wl.keep = o->keep;
  wl.nkeep = o->nkeep;
  int keep_env = o->keep_env || (o->preserve && !login_shell);
  char **env = bashos_cred_exec_build_env (&ceu, keep_env, o->nkeep ? &wl : NULL);
  if (!env) return EXECUTION_FAILURE;
  if (login_shell && chdir (u->home) < 0 && chdir ("/") < 0)
    {
      bashos_cred_exec_free_env (env);
      return EXECUTION_FAILURE;
    }
  char login_name[BC_PD_PATH_MAX + 1];
  const char *base = strrchr (u->shell, '/');
  snprintf (login_name, sizeof login_name, "-%s", base ? base + 1 : u->shell);
  char *argv[5] = { login_shell ? login_name : (char *) u->shell, NULL, NULL, NULL, NULL };
  int argc = 1;
  if (o->fast) argv[argc++] = "-f";
  if (o->cmd) { argv[argc++] = "-c"; argv[argc++] = (char *) o->cmd; }
  else if (login_shell) argv[argc++] = "-i";
  if (bsu_close_fds () < 0)
    {
      builtin_error ("close descriptors: %s", strerror (errno));
      bashos_cred_exec_free_env (env);
      return EXECUTION_FAILURE;
    }
  execve (u->shell, argv, env);
  builtin_error ("execve %s: %s", u->shell, strerror (errno));
  bashos_cred_exec_free_env (env);
  _exit (126);
}

/* util-linux is_restricted_shell: a shell not listed in /etc/shells is
   restricted. A missing /etc/shells lists /bin/sh and /bin/csh, as
   getusershell(3) does. */
static int
bsu_restricted_shell (const char *shell)
{
  FILE *f = fopen ("/etc/shells", "r");
  if (!f)
    return !(strcmp (shell, "/bin/sh") == 0 || strcmp (shell, "/bin/csh") == 0);
  char *line = NULL;
  size_t cap = 0;
  ssize_t n;
  int restricted = 1;
  while (restricted && (n = getline (&line, &cap, f)) > 0)
    {
      while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == ' ' ||
                       line[n - 1] == '\t' || line[n - 1] == '\r'))
        line[--n] = '\0';
      if (line[0] != '#' && line[0] != '\0' && strcmp (line, shell) == 0)
        restricted = 0;
    }
  free (line);
  fclose (f);
  return restricted;
}

/* getgrnam(3) by name against /etc/group, as util-linux su resolves -g/-G. */
static int
bsu_lookup_group (const char *name, gid_t *out)
{
  FILE *f = fopen ("/etc/group", "r");
  if (!f) return -1;
  char *line = NULL;
  size_t cap = 0;
  ssize_t n;
  int found = -1;
  while (found < 0 && (n = getline (&line, &cap, f)) > 0)
    {
      if (line[n - 1] == '\n') line[n - 1] = '\0';
      if (line[0] == '#' || line[0] == '\0') continue;
      char *fields[4] = { 0 };
      unsigned long v;
      if (bc_pd_fields (line, fields, 4) < 0 || strcmp (fields[0], name) != 0 ||
          bc_pd_id (fields[2], &v) < 0 || (gid_t) v != v)
        continue;
      *out = (gid_t) v;
      found = 0;
    }
  free (line);
  fclose (f);
  return found;
}

static int
bsu_add_group (bsu_opts *o, const char *name, gid_t *gid)
{
  if (o->ngroups >= BC_PD_GROUPS_MAX)
    {
      builtin_error ("specifying more than %d supplemental groups is not possible",
                     BC_PD_GROUPS_MAX - 1);
      return EXECUTION_FAILURE;
    }
  if (bsu_lookup_group (name, gid) < 0)
    {
      builtin_error ("group %s does not exist", name);
      return EXECUTION_FAILURE;
    }
  o->groups[o->ngroups++] = *gid;
  return 0;
}

static int
bsu_add_whitelist (bsu_opts *o, const char *list)
{
  size_t len = strlen (list);
  if (len + 1 > sizeof o->wl_buf - o->wl_used)
    {
      builtin_error ("whitelist-environment: list too long");
      return EX_USAGE;
    }
  char *copy = o->wl_buf + o->wl_used;
  memcpy (copy, list, len + 1);
  o->wl_used += len + 1;
  char *save = NULL;
  for (char *name = strtok_r (copy, ",", &save); name; name = strtok_r (NULL, ",", &save))
    {
      if (strchr (name, '=') || strncmp (name, "BASHSU_", 7) == 0)
        continue;
      if (o->nkeep >= BSU_WL_MAX)
        {
          builtin_error ("whitelist-environment: too many names");
          return EX_USAGE;
        }
      o->keep[o->nkeep++] = name;
    }
  return 0;
}

enum {
  BSU_O_LOGIN, BSU_O_NOLOGIN, BSU_O_KEEP, BSU_O_PRESERVE, BSU_O_FAST,
  BSU_O_PTY, BSU_O_HELP, BSU_O_COMMAND, BSU_O_SHELL, BSU_O_GROUP,
  BSU_O_SUPP, BSU_O_WHITELIST
};

static const struct { const char *name; int id; int arg; } bsu_long_opts[] = {
  { "login", BSU_O_LOGIN, 0 },
  { "no-login", BSU_O_NOLOGIN, 0 },
  { "keep-env", BSU_O_KEEP, 0 },
  { "unsafe-keep-env", BSU_O_KEEP, 0 },
  { "preserve-environment", BSU_O_PRESERVE, 0 },
  { "fast", BSU_O_FAST, 0 },
  { "pty", BSU_O_PTY, 0 },
  { "help", BSU_O_HELP, 0 },
  { "command", BSU_O_COMMAND, 1 },
  { "session-command", BSU_O_COMMAND, 1 },
  { "shell", BSU_O_SHELL, 1 },
  { "group", BSU_O_GROUP, 1 },
  { "supp-group", BSU_O_SUPP, 1 },
  { "whitelist-environment", BSU_O_WHITELIST, 1 },
};
#define BSU_N_LONG (sizeof bsu_long_opts / sizeof bsu_long_opts[0])

/* Returns 0 to continue, -1 for --help, or an exit status. */
static int
bsu_apply_opt (bsu_opts *o, int id, const char *arg)
{
  gid_t g;
  switch (id)
    {
    case BSU_O_LOGIN: o->login = 1; return 0;
    case BSU_O_NOLOGIN: o->login = 0; return 0;
    case BSU_O_KEEP: o->keep_env = 1; return 0;
    case BSU_O_PRESERVE: o->preserve = 1; return 0;
    case BSU_O_FAST: o->fast = 1; return 0;
    case BSU_O_PTY: o->pty = 1; return 0;
    case BSU_O_HELP: return -1;
    case BSU_O_COMMAND: o->cmd = arg; return 0;
    case BSU_O_SHELL: o->shell = arg; return 0;
    case BSU_O_GROUP:
      if (bsu_add_group (o, arg, &g)) return EXECUTION_FAILURE;
      o->use_gid = 1;
      o->gid = g;
      return 0;
    case BSU_O_SUPP:
      if (bsu_add_group (o, arg, &g)) return EXECUTION_FAILURE;
      o->use_supp = 1;
      return 0;
    case BSU_O_WHITELIST: return bsu_add_whitelist (o, arg);
    }
  return EX_USAGE;
}

/* util-linux su reports a malformed option with getopt_long's wording,
   adds its "Try" line and exits 1 (r96-a2-005). */
static int
bsu_usage (const char *fmt, ...)
{
  char msg[512];
  va_list ap;
  va_start (ap, fmt);
  vsnprintf (msg, sizeof msg, fmt, ap);
  va_end (ap);
  builtin_error ("%s", msg);
  fputs ("Try 'su --help' for more information.\n", stderr);
  return EXECUTION_FAILURE;
}

/* getopt_long-style parsing of util-linux su's options: bundled short
   flags (-lm), attached or separate arguments (-sSHELL, -s SHELL,
   --shell=SHELL, --shell SHELL), and unambiguous long-option prefixes.
   Options may follow the user name; only a second user name is an error.
   Sets *target. Returns 0, -1 for --help, or an exit status. */
static int
bsu_parse (WORD_LIST *list, bsu_opts *o, const char **target)
{
  int target_set = 0;
  for (WORD_LIST *p = list; p; p = p->next)
    {
      const char *w = p->word->word;
      int rc;
      if (strcmp (w, "-") == 0)
        o->login = 1;
      else if (strcmp (w, "--") == 0)
        {
          if (p->next && !target_set) { p = p->next; *target = p->word->word; target_set = 1; }
          if (p->next) { builtin_error ("extra arg %s", p->next->word->word); return EX_USAGE; }
        }
      else if (w[0] == '-' && w[1] == '-')
        {
          const char *name = w + 2;
          const char *eq = strchr (name, '=');
          size_t nlen = eq ? (size_t) (eq - name) : strlen (name);
          int match = -1, ambiguous = 0;
          for (size_t i = 0; i < BSU_N_LONG; i++)
            {
              const char *ln = bsu_long_opts[i].name;
              if (strncmp (ln, name, nlen) != 0) continue;
              if (ln[nlen] == '\0') { match = (int) i; ambiguous = 0; break; }
              if (match >= 0 && bsu_long_opts[match].id != bsu_long_opts[i].id)
                ambiguous = 1;
              else if (match < 0)
                match = (int) i;
            }
          if (ambiguous)
            {
              /* glibc lists the first match and every prefix match that
                 differs from it, in table order. */
              char list[256];
              size_t used = 0;
              int first = -1;
              list[0] = '\0';
              for (size_t i = 0; i < BSU_N_LONG; i++)
                {
                  const char *ln = bsu_long_opts[i].name;
                  if (strncmp (ln, name, nlen) != 0) continue;
                  if (first < 0) first = (int) i;
                  else if (bsu_long_opts[i].id == bsu_long_opts[first].id) continue;
                  int n = snprintf (list + used, sizeof list - used, " '--%s'", ln);
                  if (n > 0 && (size_t) n < sizeof list - used) used += (size_t) n;
                }
              return bsu_usage ("option '%s' is ambiguous; possibilities:%s", w, list);
            }
          if (match < 0)
            return bsu_usage ("unrecognized option '%s'", w);
          const char *arg = NULL;
          if (bsu_long_opts[match].arg)
            {
              if (eq) arg = eq + 1;
              else if (p->next) { p = p->next; arg = p->word->word; }
              else
                {
                  return bsu_usage ("option '--%s' requires an argument",
                                    bsu_long_opts[match].name);
                }
            }
          else if (eq)
            {
              return bsu_usage ("option '--%s' doesn't allow an argument",
                                bsu_long_opts[match].name);
            }
          if ((rc = bsu_apply_opt (o, bsu_long_opts[match].id, arg)) != 0)
            return rc;
        }
      else if (w[0] == '-')
        {
          for (const char *c = w + 1; *c; c++)
            {
              int id;
              switch (*c)
                {
                case 'l': id = BSU_O_LOGIN; break;
                case 'm': case 'p': id = BSU_O_PRESERVE; break;
                case 'f': id = BSU_O_FAST; break;
                case 'P': id = BSU_O_PTY; break;
                case 'h': id = BSU_O_HELP; break;
                case 'c': id = BSU_O_COMMAND; break;
                case 's': id = BSU_O_SHELL; break;
                case 'g': id = BSU_O_GROUP; break;
                case 'G': id = BSU_O_SUPP; break;
                case 'w': id = BSU_O_WHITELIST; break;
                default:
                  return bsu_usage ("invalid option -- '%c'", *c);
                }
              const char *arg = NULL;
              if (id >= BSU_O_COMMAND)
                {
                  if (c[1]) arg = c + 1;
                  else if (p->next) { p = p->next; arg = p->word->word; }
                  else return bsu_usage ("option requires an argument -- '%c'", *c);
                }
              if ((rc = bsu_apply_opt (o, id, arg)) != 0)
                return rc;
              if (arg) break;
            }
        }
      else if (target_set)
        { builtin_error ("extra arg %s", w); return EX_USAGE; }
      else
        {
          *target = w;
          target_set = 1;
        }
    }
  return 0;
}

extern char *su_doc[];
static int su_run (bsu_opts *o, const char *target);

int
su_builtin (WORD_LIST *list)
{
  clearerr (stdout);
  const char *target = "root";
  bsu_opts *o = calloc (1, sizeof *o);
  if (!o) { builtin_error ("%s", strerror (errno)); return EXECUTION_FAILURE; }
  o->login = -1;

  int pr = bsu_parse (list, o, &target);
  if (pr == -1)
    {
      free (o);
      for (char **d = su_doc; *d; d++) puts (*d);
      return fflush (stdout) == EOF || ferror (stdout)
               ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
    }
  if (pr != 0) { free (o); return pr; }
  int rc = su_run (o, target);
  free (o);
  return rc;
}

static int
su_run (bsu_opts *o, const char *target)
{
  /* util-linux refuses -g/-G for a caller other than root before anything
     else happens; the refusal never reaches authentication. */
  if ((o->use_gid || o->use_supp) && getuid () != 0)
    { builtin_error ("only root can specify alternative groups"); return EXECUTION_FAILURE; }
  /* No pseudo-terminal session is created here: refuse -P/--pty with the
     message util-linux gives when built without pty support. */
  if (o->pty)
    { builtin_error ("--pty is not supported for your system"); return EXECUTION_FAILURE; }
  /* The shell defaults to a login shell; -m without -l starts a normal
     shell that keeps the environment, and -l wins over -m as in util-linux. */
  int login_shell = o->login >= 0 ? o->login : !o->preserve;
  if (o->preserve && o->login == 1)
    builtin_warning ("ignoring --preserve-environment, it's mutually exclusive with --login");

  bashos_auth_user au;
  if (!bsu_valid_user_name (target))
    { builtin_error ("invalid user: %s", target); return EX_USAGE; }
  int lr = bashos_lookup_user (target, &au);
  if (lr == -2) { builtin_error ("cannot read passwd database: %s", strerror (errno)); return EXECUTION_FAILURE; }
  if (lr == -1) { builtin_error ("no such user: %s", target); return EXECUTION_FAILURE; }
  bc_user_info u;
  memset (&u, 0, sizeof u);
  strncpy (u.name, au.name, sizeof u.name - 1);
  u.uid = au.uid;
  u.gid = au.gid;
  strncpy (u.gecos, au.gecos, sizeof u.gecos - 1);
  strncpy (u.home, au.home, sizeof u.home - 1);
  strncpy (u.shell, au.shell, sizeof u.shell - 1);

  /* -s, or $SHELL under -m, as util-linux: a caller other than root gets
     the requested shell only when the target's own shell is listed in
     /etc/shells; otherwise the target's shell is used. */
  const char *shell = o->shell;
  if (!shell && o->preserve && !login_shell)
    {
      shell = getenv ("SHELL");
      if (shell && !*shell) shell = NULL;
    }
  if (shell && getuid () != 0 && bsu_restricted_shell (u.shell))
    {
      builtin_warning ("using restricted shell %s", u.shell);
      shell = NULL;
    }
  if (shell)
    {
      if (!*shell || strlen (shell) >= sizeof u.shell)
        { builtin_error ("invalid shell: %s", shell); return EXECUTION_FAILURE; }
      memset (u.shell, 0, sizeof u.shell);
      memcpy (u.shell, shell, strlen (shell));
    }

  /* authority-route.h rule 2: decided once, before the child exists. */
  int versioned = bashos_route_present (BASHOS_ROUTE_IDENTITY_NODE);

  /* Authentication, partial credential changes and exec belong to an owned
     child. Never return into the shell with altered IDs or dumpability. */
  bos_child_wait waiting;
  if (bos_child_wait_begin (&waiting) < 0)
    { builtin_error ("child wait: %s", strerror (errno)); return EXECUTION_FAILURE; }
  /* The reader restores its tty on normal returns. Keep a parent-side snapshot
     as well: SIGINT/SIGTERM can kill the child while echo is disabled. */
  int tty = -1;
  struct termios saved_tty;
  if (getuid () != 0)
    {
      tty = open ("/dev/tty", O_RDWR | O_CLOEXEC);
      if (tty < 0 && isatty (STDIN_FILENO))
        tty = fcntl (STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
      if (tty >= 0 && tcgetattr (tty, &saved_tty) < 0)
        { close (tty); tty = -1; }
    }
  pid_t pid = fork ();
  if (pid != 0)
    {
      int status = 0, rc = EXECUTION_FAILURE;
      if (pid < 0) builtin_error ("fork: %s", strerror (errno));
      else
        {
          pid_t w;
          do { w = waitpid (pid, &status, 0); } while (w < 0 && errno == EINTR);
          if (w < 0) builtin_error ("waitpid: %s", strerror (errno));
          else if (WIFEXITED (status)) rc = WEXITSTATUS (status);
          else if (WIFSIGNALED (status)) rc = 128 + WTERMSIG (status);
        }
      if (tty >= 0)
        { (void) tcsetattr (tty, TCSANOW, &saved_tty); close (tty); }
      bos_child_wait_end (&waiting);
      return rc;
    }
  if (tty >= 0) close (tty);
  bos_child_wait_child (&waiting);
  sigset_t empty;
  sigemptyset (&empty);
  sigprocmask (SIG_SETMASK, &empty, NULL);
  for (int sig = 1; sig < NSIG; sig++)
    if (sig != SIGKILL && sig != SIGSTOP) signal (sig, SIG_DFL);

  if (getuid () != 0)
    {
      /* Non-root su owns target-password bytes and PHC verification in this
         process, so make the process non-dumpable before prompting. */
      if (prctl (PR_SET_DUMPABLE, 0, 0, 0, 0) < 0)
        builtin_warning ("prctl(PR_SET_DUMPABLE,0): %s", strerror (errno));
      int vr = versioned ? bsu_verify_user_v2 (&u) : bsu_verify_user_interactive (target);
      if (vr != 0) _exit (vr == 1 ? EXECUTION_FAILURE : EX_USAGE);
    }

  _exit (bsu_exec_user (&u, o, login_shell, versioned));
}

char *su_doc[] = {
  "Switch user with C-owned password verification.",
  "",
  "    su [options] [-] [USER]",
  "",
  "    -, -l, --login         start a login shell (the default)",
  "    --no-login             start a normal shell",
  "    -m, -p, --preserve-environment",
  "                           keep the environment (dangerous names are",
  "                           still removed); ignored with --login",
  "    --keep-env             keep the environment, even for a login shell",
  "    -w, --whitelist-environment LIST",
  "                           keep the comma-separated variables in LIST",
  "    -c, --command CMD      pass CMD to the shell with -c",
  "    --session-command CMD  same as -c (no new session is created)",
  "    -f, --fast             pass -f to the shell",
  "    -s, --shell SHELL      run SHELL; for a caller other than root only",
  "                           when the target's shell is in /etc/shells",
  "    -g, --group GROUP      primary group (root only)",
  "    -G, --supp-group GROUP supplementary group (root only); the first",
  "                           is the primary group when -g is not given",
  "    -P, --pty              not supported: refused before authentication",
  "",
  "Options are applied only after authentication and never change who may",
  "switch to the target account.",
  "",
  "Non-root callers authenticate as the target user through the same",
  "Argon2id PHC shadow format used by passwd. Password bytes are",
  "read from a tty into an mlock'd C buffer and wiped before return.",
  "A short-lived kernel auth token is minted and consumed internally",
  "immediately before the credential transition.",
  "",
  "When /dev/bashos-auth-v2 exists the kernel decides instead: a caller",
  "other than uid 0 must pass its native verifier for the target account,",
  "and a refusal or error is final. No shadow record is read and no token",
  "is minted. uid 0 has no password to verify and drops directly once",
  "that node passes its checks.",
  (char *) NULL
};

struct builtin su_struct = {
  "su",
  su_builtin,
  BUILTIN_ENABLED,
  su_doc,
  "su [options] [-] [USER]",
  0
};
