/* SPDX-License-Identifier: MIT */
/* passwd.c — password verification for bash-os.
 *
 * Stage 35 first slice: move password verification out of shell scripts.
 * This loadable reads password bytes into C-owned memory, verifies the
 * existing Argon2id PHC strings from /etc/shadow, wipes the password buffer,
 * and returns only an exit status to Bash.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <limits.h>
#include <pwd.h>
#include <termios.h>
#include <time.h>
#include <sys/ioctl.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <dirent.h>
#include <poll.h>
#include <signal.h>
#include <syslog.h>

#include "_monocypher_monocypher-ed25519.h"
#include "_bashauth_pwverify.h"
#include "_bashauth_passwd_lookup.h"
#include "loadables.h"
#include "unwind_prot.h"

#define BPW_MAX_PASSWORD 4096
#define BPW_LOCK_FAIL_MAX 5
#define BPW_LOCK_WINDOW 600
#define BPW_LOCK_DURATION 900
#define BPW_AUTH_IOC_MAGIC 0xBA
#define BPW_AUTH_DEV "/dev/bashos-auth"
#define BPW_AUTH_FEAT_SECRETS (1ull << 0)
/* Own-account status records (a2-006, a2-007); see bpw_publish_status. */
#define BPW_STATUS_DIR "/run/bash-os/account-status"
#define BPW_STATUS_MAGIC "bashos-account-status 1"
#define BPW_STATUS_MAX 1024
#define BPW_STATUS_SOURCE_MAX (8u << 20)
#define BPW_STATUS_ACL_LEN 44

/* QUIT exits on a terminating signal without running the general unwind list,
   and runs an interrupt trap before unwinding.  Release this invocation's
   registered tty, secret and account resources before either path.  A nested
   interrupt count greater than one only decrements the count, without jumping. */
static void
bpw_check_signals (void)
{
  if (terminating_signal || interrupt_state == 1)
    run_unwind_frame ("passwd environment snapshot");
  QUIT;
}

/* "passwd: message" on stderr, as shadow-utils passwd prints its
   diagnostics: builtin_error would add the calling shell's
   "bash: line N: " source prefix (r99-a1-006).  Standard output is
   flushed first so the two streams interleave as a program's would.
   bpw_quiet drops the message (bpw_own_change). */
static int bpw_quiet;
static void bpw_error (const char *fmt, ...) __attribute__ ((format (printf, 1, 2)));
static void
bpw_error (const char *fmt, ...)
{
  va_list ap;
  if (bpw_quiet) return;
  fflush (stdout);
  fputs ("passwd: ", stderr);
  va_start (ap, fmt);
  vfprintf (stderr, fmt, ap);
  va_end (ap);
  fputc ('\n', stderr);
  fflush (stderr);
}

/* RFC 9106 §4 lists two recommended argon2id parameter sets:
 *   - m=2^16 KiB (64 MiB), t=3, p=1  — recommended for high-security
 *     contexts. Was the bash-os default through v3.4.
 *   - m=2^14.246 KiB (~19 MiB), t=2, p=1 — minimum recommended for
 *     resource-constrained contexts.
 * bash-os historically shipped with a 128 MiB QEMU default, where a
 * 64 MiB mlock'd argon2 working set could run the guest into OOM-kill
 * on the first `passwd add`. The launcher now defaults to 512 MiB
 * to keep the initramfs-backed writable root above 128 MiB, but this
 * 19 MiB / t=2 / p=1 floor remains the conservative default for small
 * or overridden boots. Operators can override via PHCLIB_M / PHCLIB_T /
 * PHCLIB_P env vars (clamped to [1024,262144] / [1,10] / [1,8] at use
 * time). Re-tuned 2026-05-13; launcher default raised 2026-06-04. */
#define BPW_ARGON_M 19456
#define BPW_ARGON_T 2
#define BPW_ARGON_P 1
#define BPW_HASH_LEN 32

struct bpw_auth_version {
  unsigned int abi_major;
  unsigned int abi_minor;
  unsigned long long features;
  unsigned char reserved[16];
};

struct bpw_auth_handle {
  unsigned int id;
  unsigned int flags;
};

struct bpw_auth_secret_write {
  unsigned int id;
  unsigned int len;
  unsigned long long user_ptr;
};

struct bpw_auth_secret_export {
  unsigned int id;
  unsigned int len;
  unsigned long long user_ptr;
};

struct bpw_auth_secret_compare {
  unsigned int id_a;
  unsigned int id_b;
  unsigned int result;
  unsigned int flags;
};

#define BPW_AUTH_IOC_VERSION \
  _IOR(BPW_AUTH_IOC_MAGIC, 0x01, struct bpw_auth_version)
#define BPW_AUTH_IOC_NEW_SECRET \
  _IOWR(BPW_AUTH_IOC_MAGIC, 0x02, struct bpw_auth_handle)
#define BPW_AUTH_IOC_WRITE_SECRET \
  _IOW(BPW_AUTH_IOC_MAGIC, 0x03, struct bpw_auth_secret_write)
#define BPW_AUTH_IOC_SEAL_SECRET \
  _IOW(BPW_AUTH_IOC_MAGIC, 0x04, struct bpw_auth_handle)
#define BPW_AUTH_IOC_CLEAR_SECRET \
  _IOW(BPW_AUTH_IOC_MAGIC, 0x05, struct bpw_auth_handle)
#define BPW_AUTH_IOC_EXPORT_ONCE \
  _IOWR(BPW_AUTH_IOC_MAGIC, 0x06, struct bpw_auth_secret_export)
#define BPW_AUTH_IOC_SAME_SECRET \
  _IOWR(BPW_AUTH_IOC_MAGIC, 0x07, struct bpw_auth_secret_compare)

static unsigned int
bpw_env_uint (const char *name, unsigned int def, unsigned int min, unsigned int max)
{
  const char *s = getenv (name);
  if (!s || !*s) return def;
  char *end = NULL;
  unsigned long v = strtoul (s, &end, 10);
  if (end == s || *end != '\0' || v < min || v > max) return def;
  return (unsigned int) v;
}

typedef struct {
  unsigned int m, t, p;
  char salt_hex[129];
  char hash_hex[257];
} bpw_phc;

typedef struct {
  char name[64];
  unsigned int uid;
  unsigned int gid;
  char gecos[128];
  char home[256];
  char shell[256];
} bpw_user;

typedef struct {
  int fd;
  unsigned int id;
  int owns_fd;
} bpw_secret_ref;

typedef struct {
  char phc[512];
  int fd;
  dev_t dev;
  ino_t ino;
} bpw_auth_snapshot;

static int bpw_read_tty_password (const char *prompt, unsigned char **out, size_t *out_len);
static int bpw_verify_user_buf (const char *user, const unsigned char *pw, size_t pw_len);
static int bpw_temp_open (const char *path, char *tmp, size_t tmpsz, mode_t mode);
static int bpw_fsync_parent (const char *path);
static int bpw_id_in_file (const char *path, unsigned int id, int is_group);
static void bpw_republish (void);

static void
bpw_wipe (void *p, size_t n)
{
  if (!p || n == 0) return;
  crypto_wipe (p, n);
}

/* Memory for a password: kept out of swap, where allowed, and core files. */
static void *
bpw_private_map (size_t size)
{
  void *p = mmap (NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) return NULL;
  (void) mlock (p, size);
  (void) madvise (p, size, MADV_DONTDUMP);
  return p;
}

static void
bpw_release_tty_password (unsigned char *p)
{
  if (!p) return;
  bpw_wipe (p, BPW_MAX_PASSWORD);
  munlock (p, BPW_MAX_PASSWORD);
  munmap (p, BPW_MAX_PASSWORD);
}

static int
bpw_kernel_secrets_disabled (void)
{
  const char *v = getenv ("BASHPASSWD_KERNEL_SECRETS");
  return v && strcmp (v, "0") == 0;
}

static int
bpw_kernel_secrets_required (void)
{
  const char *v = getenv ("BASHPASSWD_REQUIRE_KERNEL_SECRETS");
  return v && strcmp (v, "0") != 0;
}

static int
bpw_auth_open_optional (void)
{
  if (bpw_kernel_secrets_disabled ())
    return -1;

  int fd = open (BPW_AUTH_DEV, O_RDWR | O_CLOEXEC);
  if (fd < 0)
    {
      if (bpw_kernel_secrets_required ())
        bpw_error ("%s: %s", BPW_AUTH_DEV, strerror (errno));
      return -1;
    }
  int fl = fcntl (fd, F_GETFD, 0);
  if (fl >= 0)
    (void) fcntl (fd, F_SETFD, fl | FD_CLOEXEC);

  struct bpw_auth_version v;
  memset (&v, 0, sizeof v);
  if (ioctl (fd, BPW_AUTH_IOC_VERSION, &v) < 0 ||
      v.abi_major != 1 ||
      (v.features & BPW_AUTH_FEAT_SECRETS) == 0)
    {
      if (bpw_kernel_secrets_required ())
        bpw_error ("%s: missing secret-slot support", BPW_AUTH_DEV);
      close (fd);
      return -1;
    }
  return fd;
}

static int
bpw_secret_new (bpw_secret_ref *s)
{
  int fd = bpw_auth_open_optional ();
  if (fd < 0)
    return bpw_kernel_secrets_required () ? -1 : -2;

  struct bpw_auth_handle h;
  memset (&h, 0, sizeof h);
  if (ioctl (fd, BPW_AUTH_IOC_NEW_SECRET, &h) < 0)
    {
      bpw_error ("kernel secret create: %s", strerror (errno));
      close (fd);
      return -1;
    }
  s->fd = fd;
  s->id = h.id;
  s->owns_fd = 1;
  return 0;
}

static int
bpw_secret_new_on_fd (int fd, bpw_secret_ref *s)
{
  struct bpw_auth_handle h;
  memset (&h, 0, sizeof h);
  if (ioctl (fd, BPW_AUTH_IOC_NEW_SECRET, &h) < 0)
    {
      bpw_error ("kernel secret create: %s", strerror (errno));
      return -1;
    }
  s->fd = fd;
  s->id = h.id;
  s->owns_fd = 0;
  return 0;
}

static void
bpw_secret_clear (bpw_secret_ref *s)
{
  if (!s || s->fd < 0)
    return;
  struct bpw_auth_handle h;
  memset (&h, 0, sizeof h);
  h.id = s->id;
  (void) ioctl (s->fd, BPW_AUTH_IOC_CLEAR_SECRET, &h);
  if (s->owns_fd)
    close (s->fd);
  s->fd = -1;
  s->id = 0;
  s->owns_fd = 0;
}

static int
bpw_secret_write (const bpw_secret_ref *s, const void *buf, size_t len)
{
  if (len == 0)
    return 0;
  if (len > BPW_MAX_PASSWORD)
    {
      errno = E2BIG;
      return -1;
    }
  struct bpw_auth_secret_write w;
  memset (&w, 0, sizeof w);
  w.id = s->id;
  w.len = (unsigned int) len;
  w.user_ptr = (unsigned long long) (uintptr_t) buf;
  return ioctl (s->fd, BPW_AUTH_IOC_WRITE_SECRET, &w);
}

static int
bpw_secret_seal (const bpw_secret_ref *s)
{
  struct bpw_auth_handle h;
  memset (&h, 0, sizeof h);
  h.id = s->id;
  return ioctl (s->fd, BPW_AUTH_IOC_SEAL_SECRET, &h);
}

static int
bpw_secret_same (const bpw_secret_ref *a, const bpw_secret_ref *b)
{
  struct bpw_auth_secret_compare c;
  memset (&c, 0, sizeof c);
  c.id_a = a->id;
  c.id_b = b->id;
  if (ioctl (a->fd, BPW_AUTH_IOC_SAME_SECRET, &c) < 0)
    return -1;
  return c.result ? 1 : 0;
}

static int
bpw_secret_export_once (const bpw_secret_ref *s, unsigned char **out, size_t *out_len)
{
  unsigned char *buf = bpw_private_map (BPW_MAX_PASSWORD);
  if (!buf)
    return -1;

  struct bpw_auth_secret_export e;
  memset (&e, 0, sizeof e);
  e.id = s->id;
  e.len = BPW_MAX_PASSWORD;
  e.user_ptr = (unsigned long long) (uintptr_t) buf;
  if (ioctl (s->fd, BPW_AUTH_IOC_EXPORT_ONCE, &e) < 0)
    {
      int err = errno;
      bpw_release_tty_password (buf);
      errno = err;
      return -1;
    }
  *out = buf;
  *out_len = e.len;
  return 0;
}

static int
bpw_hexval (int c)
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static int
bpw_unhex (const char *hex, unsigned char *out, size_t outsz)
{
  size_t o = 0;
  int hi = -1;
  for (const char *p = hex; *p; p++)
    {
      int v = bpw_hexval ((unsigned char) *p);
      if (v < 0) return -1;
      if (hi < 0) { hi = v; continue; }
      if (o >= outsz) return -1;
      out[o++] = (unsigned char) ((hi << 4) | v);
      hi = -1;
    }
  return hi < 0 ? (int) o : -1;
}

/* Account names follow the system rule useradd, su and login apply
   (bashos_valid_user_name), so passwd can change every account that
   useradd can create (r95-q-005). */
static int
bpw_valid_user (const char *u)
{
  return bashos_valid_user_name (u);
}

/* Bash getenv() reuses one allocation for command-local assignments.
   Own the account paths and default user for the complete invocation so a
   later environment lookup cannot invalidate a path retained by a mutation.
   A stack of snapshots also preserves an outer invocation across a trap. */
typedef struct bpw_environment {
  char *passwd_path, *shadow_path, *group_path, *lock_dir, *user, *status_dir, *socket_path;
  /* status_system: the account files are /etc/passwd and /etc/shadow, and
     the record directory is always BPW_STATUS_DIR.  status_dir_explicit:
     other account files with BASHOS_ACCOUNT_STATUS_DIR naming their own
     record directory.  status_dir_ignored: that variable was set but not
     used, because the account files are the system's. */
  int status_system, status_dir_explicit, status_dir_ignored;
  struct bpw_environment *previous;
} bpw_environment;

static bpw_environment *bpw_current_environment;

static const char *bpw_passwd_path (void) { return bpw_current_environment->passwd_path; }
static const char *bpw_shadow_path (void) { return bpw_current_environment->shadow_path; }
static const char *bpw_group_path (void) { return bpw_current_environment->group_path; }
static const char *bpw_lock_dir (void) { return bpw_current_environment->lock_dir; }
static const char *bpw_status_dir (void) { return bpw_current_environment->status_dir; }

static const char *
bpw_configured_shadow_path (void)
{
  const char *path = getenv ("PHCLIB_SHADOW");
  if (!path || !*path) path = getenv ("SHADOW_FILE");
  if (!path || !*path) path = "/etc/shadow";
  return path;
}

static const char *
bpw_configured_passwd_path (void)
{
  const char *path = getenv ("PHCLIB_PASSWD");
  if (!path || !*path) path = getenv ("PASSWD_FILE");
  if (!path || !*path) path = "/etc/passwd";
  return path;
}

/* Split all seven passwd fields, including empty ones such as GECOS.
   strtok_r skips empty fields and silently shifts HOME into SHELL. */
static int
bpw_passwd_fields (char *line, char *fields[7])
{
  char *p = line;
  for (int i = 0; i < 6; i++)
    {
      fields[i] = p;
      p = strchr (p, ':');
      if (!p) return -1;
      *p++ = '\0';
    }
  if (strchr (p, ':')) return -1;
  fields[6] = p;
  return 0;
}

static const char *
bpw_configured_group_path (void)
{
  const char *path = getenv ("PHCLIB_GROUP");
  if (!path || !*path) path = getenv ("GROUP_FILE");
  if (!path || !*path) path = "/etc/group";
  return path;
}

static void
bpw_print_b64 (const unsigned char *buf, size_t n, char *out)
{
  static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t i = 0, j = 0;
  while (i + 3 <= n)
    {
      unsigned int v = ((unsigned int) buf[i] << 16) | ((unsigned int) buf[i+1] << 8) | buf[i+2];
      out[j++] = alphabet[v >> 18]; out[j++] = alphabet[(v >> 12) & 63];
      out[j++] = alphabet[(v >> 6) & 63]; out[j++] = alphabet[v & 63];
      i += 3;
    }
  if (i < n)
    {
      unsigned int v = (unsigned int) buf[i] << 16;
      if (i + 1 < n) v |= (unsigned int) buf[i+1] << 8;
      out[j++] = alphabet[v >> 18]; out[j++] = alphabet[(v >> 12) & 63];
      if (i + 1 < n) out[j++] = alphabet[(v >> 6) & 63];
    }
  out[j] = '\0';
}

static int
bpw_random_bytes (unsigned char *buf, size_t n)
{
  int fd = open ("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd < 0) { bpw_error ("/dev/urandom: %s", strerror (errno)); return -1; }
  size_t off = 0;
  while (off < n)
    {
      ssize_t r = read (fd, buf + off, n - off);
      if (r < 0) { if (errno == EINTR) continue; close (fd); return -1; }
      if (r == 0) { close (fd); errno = EIO; return -1; }
      off += (size_t) r;
    }
  close (fd);
  return 0;
}

static int
bpw_parse_phc (const char *phc, bpw_phc *out)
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
bpw_shadow_phc_capture (const char *user, char *out, size_t outsz,
                        bpw_auth_snapshot *auth)
{
  const char *path = bpw_shadow_path ();

  FILE *f = fopen (path, "r");
  if (!f) { bpw_error ("cannot read %s: %s", path, strerror (errno)); return -1; }

  char *line = NULL;
  size_t cap = 0;
  ssize_t n;
  int rc = -1;
  while ((n = getline (&line, &cap, f)) > 0)
    {
      if (n && line[n - 1] == '\n') line[n - 1] = '\0';
      char *first_colon = strchr (line, ':');
      if (!first_colon) continue;
      *first_colon = '\0';
      if (strcmp (line, user) != 0) continue;
      char *phc = first_colon + 1;
      char *next = strchr (phc, ':');
      if (next) *next = '\0';
      if (phc[0] == '\0' || phc[0] == '!' || phc[0] == '*')
        { bpw_error ("%s is locked or has no password", user); rc = -2; break; }
      if (strlen (phc) >= outsz) { bpw_error ("shadow PHC too long"); rc = -1; break; }
      if (auth)
        {
          struct stat st;
          int fd = fcntl (fileno (f), F_DUPFD_CLOEXEC, 3);
          if (fd < 0 || fstat (fd, &st) < 0)
            {
              if (fd >= 0) close (fd);
              bpw_error ("cannot retain authenticated shadow: %s", strerror (errno));
              break;
            }
          auth->fd = fd;
          auth->dev = st.st_dev;
          auth->ino = st.st_ino;
        }
      strcpy (out, phc);
      rc = 0;
      break;
    }
  free (line);
  fclose (f);
  if (rc == -1) bpw_error ("no shadow entry for %s", user);
  return rc;
}

static int
bpw_shadow_phc (const char *user, char *out, size_t outsz)
{
  return bpw_shadow_phc_capture (user, out, outsz, NULL);
}

/* Decimal id, same acceptance as login lookup: empty and non-numeric
   fields are rejected rather than becoming uid 0 or gid 0. */
static int
bpw_parse_id (const char *s, unsigned int *out)
{
  unsigned long v = 0;
  if (!s || !*s || !out) return -1;
  for (const char *p = s; *p; p++)
    {
      if (*p < '0' || *p > '9') return -1;
      unsigned digit = (unsigned) (*p - '0');
      if (v > (4294967295UL - digit) / 10) return -1;
      v = v * 10 + digit;
    }
  if (v >= 4294967295UL) return -1;
  *out = (unsigned int) v;
  return 0;
}

static int
bpw_lookup_user (const char *user, bpw_user *out, const char *default_shell)
{
  FILE *f = fopen (bpw_passwd_path (), "r");
  if (!f) return -1;
  char *line = NULL;
  size_t cap = 0;
  ssize_t n;
  int rc = -1;
  while ((n = getline (&line, &cap, f)) > 0)
    {
      if (n && line[n - 1] == '\n') line[n - 1] = '\0';
      char *fields[7];
      if (bpw_passwd_fields (line, fields) < 0 ||
          strcmp (fields[0], user) != 0) continue;
      unsigned int uid, gid;
      if (bpw_parse_id (fields[2], &uid) < 0 || bpw_parse_id (fields[3], &gid) < 0)
        continue;
      memset (out, 0, sizeof *out);
      snprintf (out->name, sizeof out->name, "%s", fields[0]);
      out->uid = uid;
      out->gid = gid;
      snprintf (out->gecos, sizeof out->gecos, "%s", fields[4]);
      snprintf (out->home, sizeof out->home, "%s", *fields[5] ? fields[5] : "/");
      snprintf (out->shell, sizeof out->shell, "%s", *fields[6] ? fields[6] : default_shell);
      rc = 0;
      break;
    }
  free (line);
  fclose (f);
  return rc;
}

/* shadow-utils passwd's refusals for a named account (r95-q-005):
   "Provided user name is not a valid name" or "user 'NAME' does not
   exist", exit 1.  A status query (STRICT 0) still shows an existing
   account whatever its name. */
static int
bpw_require_user (const char *name, bpw_user *out, int strict)
{
  int valid = bpw_valid_user (name);
  if ((strict && !valid) || bpw_lookup_user (name, out, "/bin/sh") < 0)
    {
      if (!valid) bpw_error ("Provided user name is not a valid name");
      else bpw_error ("user '%s' does not exist", name);
      return -1;
    }
  return 0;
}

static int
bpw_user_uid_token (const char *user, char *out, size_t outsz)
{
  const char *path = bpw_passwd_path ();

  FILE *f = fopen (path, "r");
  if (f)
    {
      char *line = NULL;
      size_t cap = 0;
      ssize_t n;
      while ((n = getline (&line, &cap, f)) > 0)
        {
          if (n && line[n - 1] == '\n') line[n - 1] = '\0';
          char *fields[7];
          if (bpw_passwd_fields (line, fields) == 0 &&
              strcmp (fields[0], user) == 0 && *fields[2])
            {
              snprintf (out, outsz, "%s", fields[2]);
              free (line);
              fclose (f);
              return 0;
            }
        }
      free (line);
      fclose (f);
    }

  /* Tests may provide a shadow-only fixture. Fall back to a username
     token so lockout still works there; real systems use uid scope. */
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
bpw_configured_lock_dir (void)
{
  const char *d = getenv ("BPW_LOCK_DIR");
  if (!d || !*d) d = "/run/login";
  return d;
}

static int
bpw_lock_path (const char *user, char *out, size_t outsz)
{
  char tok[64];
  if (bpw_user_uid_token (user, tok, sizeof tok) < 0)
    return -1;
  snprintf (out, outsz, "%s/fail.%s", bpw_lock_dir (), tok);
  return 0;
}

static int
bpw_read_lock_state (const char *path, int *count, long *last, long *locked_until)
{
  *count = 0;
  *last = 0;
  *locked_until = 0;

  FILE *f = fopen (path, "r");
  if (!f) return 0;
  char line[128];
  while (fgets (line, sizeof line, f))
    {
      if (strncmp (line, "COUNT=", 6) == 0) *count = atoi (line + 6);
      else if (strncmp (line, "LAST=", 5) == 0) *last = strtol (line + 5, NULL, 10);
      else if (strncmp (line, "LOCKED_UNTIL=", 13) == 0) *locked_until = strtol (line + 13, NULL, 10);
    }
  fclose (f);
  return 0;
}

static int
bpw_check_lockout (const char *user)
{
  char path[256];
  if (bpw_lock_path (user, path, sizeof path) < 0)
    return 0;
  int count;
  long last, locked_until;
  bpw_read_lock_state (path, &count, &last, &locked_until);
  long now = (long) time (NULL);
  if (locked_until > now)
    {
      bpw_error ("account locked; try again in %ld seconds", locked_until - now);
      return -1;
    }
  return 0;
}

static void
bpw_record_failure (const char *user)
{
  const char *dir = bpw_lock_dir ();
  if (mkdir (dir, 0700) < 0 && errno != EEXIST)
    return;

  char path[256], tmp[512];
  if (bpw_lock_path (user, path, sizeof path) < 0)
    return;
  int count;
  long last, locked_until;
  bpw_read_lock_state (path, &count, &last, &locked_until);

  long now = (long) time (NULL);
  if (now - last > BPW_LOCK_WINDOW)
    count = 0;
  count++;
  last = now;
  if (count >= BPW_LOCK_FAIL_MAX)
    locked_until = now + BPW_LOCK_DURATION;
  else
    locked_until = 0;

  int fd = bpw_temp_open (path, tmp, sizeof tmp, 0600);
  if (fd < 0) return;
  FILE *f = fdopen (fd, "w");
  if (!f) { close (fd); unlink (tmp); return; }
  fprintf (f, "COUNT=%d\nLAST=%ld\nLOCKED_UNTIL=%ld\n", count, last, locked_until);
  fflush (f);
  fd = fileno (f);
  if (fd >= 0) fsync (fd);
  fclose (f);
  chmod (tmp, 0600);
  rename (tmp, path);
}

static void
bpw_record_success (const char *user)
{
  char path[256];
  if (bpw_lock_path (user, path, sizeof path) == 0)
    unlink (path);
}

static int
bpw_verify_secret (const unsigned char *pw, size_t pw_len, const char *phc)
{
  int rc = bashos_verify_phc_secret (pw, pw_len, phc);
  if (rc < 0)
    bpw_error ("unsupported or malformed PHC string");
  return rc;
}

static int
bpw_hash_secret (const unsigned char *pw, size_t pw_len, char *out, size_t outsz)
{
  unsigned char salt[16];
  unsigned char hash[BPW_HASH_LEN];
  if (bpw_random_bytes (salt, sizeof salt) < 0)
    return -1;

  unsigned int argon_m = bpw_env_uint ("PHCLIB_M", BPW_ARGON_M, 1024, 262144);
  unsigned int argon_t = bpw_env_uint ("PHCLIB_T", BPW_ARGON_T, 1, 10);
  unsigned int argon_p = bpw_env_uint ("PHCLIB_P", BPW_ARGON_P, 1, 8);
  size_t work_bytes = (size_t) argon_m * 1024;
  void *work = malloc (work_bytes);
  if (!work) { bpw_error ("argon2id: out of memory"); return -1; }
  int locked = (mlock (work, work_bytes) == 0);

  crypto_argon2_config cfg = {
    .algorithm = CRYPTO_ARGON2_ID,
    .nb_blocks = argon_m,
    .nb_passes = argon_t,
    .nb_lanes = argon_p,
  };
  crypto_argon2_inputs in = {
    .pass = pw,
    .salt = salt,
    .pass_size = (uint32_t) pw_len,
    .salt_size = (uint32_t) sizeof salt,
  };
  crypto_argon2 (hash, sizeof hash, work, cfg, in, crypto_argon2_no_extras);
  bpw_wipe (work, work_bytes);
  if (locked) munlock (work, work_bytes);
  free (work);

  char salt_hex[(sizeof salt * 4 + 2) / 3 + 1], hash_hex[(sizeof hash * 4 + 2) / 3 + 1];
  bpw_print_b64 (salt, sizeof salt, salt_hex);
  bpw_print_b64 (hash, sizeof hash, hash_hex);
  int n = snprintf (out, outsz, "$argon2id$v=19$m=%u,t=%u,p=%u$%s$%s",
                    argon_m, argon_t, argon_p, salt_hex, hash_hex);
  bpw_wipe (salt, sizeof salt);
  bpw_wipe (hash, sizeof hash);
  bpw_wipe (salt_hex, sizeof salt_hex);
  bpw_wipe (hash_hex, sizeof hash_hex);
  return (n > 0 && (size_t) n < outsz) ? 0 : -1;
}

/* The first entry must also be wiped if Bash unwinds during confirmation. */
static void
bpw_unwind_password (void *arg)
{
  unsigned char **p = arg;
  bpw_release_tty_password (*p);
  *p = NULL;
}

static int
bpw_read_new_password (unsigned char **out, size_t *out_len)
{
  unsigned char *a = NULL, *b = NULL;
  size_t al = 0, bl = 0;
  if (bpw_read_tty_password ("New password: ", &a, &al) < 0) return -1;
  begin_unwind_frame ("passwd confirmation");
  add_unwind_protect (bpw_unwind_password, &a);
  int confirmation = bpw_read_tty_password ("Retype new password: ", &b, &bl);
  discard_unwind_frame ("passwd confirmation");
  if (confirmation < 0)
    {
      bpw_release_tty_password (a);
      return -1;
    }
  if (al == 0)
    {
      bpw_error ("empty password rejected");
      bpw_release_tty_password (a);
      bpw_release_tty_password (b);
      return -1;
    }
  if (al != bl || memcmp (a, b, al) != 0)
    {
      bpw_error ("passwords did not match");
      bpw_release_tty_password (a);
      bpw_release_tty_password (b);
      return -1;
    }
  bpw_release_tty_password (b);
  *out = a;
  *out_len = al;
  return 0;
}

static int
bpw_parent_dir (const char *path, char *dir, size_t dirsz)
{
  const char *slash = strrchr (path, '/');
  if (!slash)
    return snprintf (dir, dirsz, ".") < (int) dirsz ? 0 : -1;
  if (slash == path)
    return snprintf (dir, dirsz, "/") < (int) dirsz ? 0 : -1;
  size_t n = (size_t) (slash - path);
  if (n == 0 || n >= dirsz) return -1;
  memcpy (dir, path, n);
  dir[n] = '\0';
  return 0;
}

static int
bpw_temp_open (const char *path, char *tmp, size_t tmpsz, mode_t mode)
{
  char dir[512];
  struct stat st;
  if (bpw_parent_dir (path, dir, sizeof dir) < 0 ||
      lstat (dir, &st) < 0 ||
      !S_ISDIR (st.st_mode))
    {
      bpw_error ("unsafe temp parent for %s", path);
      return -1;
    }
  if (st.st_uid != geteuid ())
    {
      bpw_error ("refusing temp file in directory not owned by caller: %s", dir);
      return -1;
    }
  if (st.st_mode & (S_IWGRP | S_IWOTH))
    {
      bpw_error ("refusing temp file in group/world-writable dir: %s", dir);
      return -1;
    }

  int n = snprintf (tmp, tmpsz, "%s/.%s.XXXXXX", dir, strrchr (path, '/') ? strrchr (path, '/') + 1 : path);
  if (n <= 0 || (size_t) n >= tmpsz)
    {
      bpw_error ("temp file name too long for %s", path);
      errno = ENAMETOOLONG;
      return -1;
    }

  int fd = mkstemp (tmp);
  if (fd < 0)
    {
      int saved = errno;
      bpw_error ("create temp file in %s: %s", dir, strerror (saved));
      errno = saved;
      return -1;
    }
  if (fcntl (fd, F_SETFD, FD_CLOEXEC) < 0 ||
      fchmod (fd, mode) < 0)
    {
      int saved = errno;
      close (fd);
      unlink (tmp);
      bpw_error ("prepare temp file %s: %s", tmp, strerror (saved));
      errno = saved;
      return -1;
    }
  /* The replacement keeps the file's group: Debian's /etc/shadow and
     /etc/gshadow are root:shadow 0640 (a2-103). Best effort, as only
     root can give a file away. */
  struct stat cur;
  if (stat (path, &cur) == 0 && cur.st_gid != getegid ())
    (void) fchown (fd, (uid_t) -1, cur.st_gid);
  return fd;
}

static int
bpw_fsync_parent (const char *path)
{
  char dir[512];
  if (bpw_parent_dir (path, dir, sizeof dir) < 0)
    return -1;
  int dfd = open (dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0)
    return -1;
  int rc = fsync (dfd);
  close (dfd);
  return rc;
}

static int
bpw_shadow_set (const char *user, const char *phc, int add_missing)
{
  if (!bpw_valid_user (user)) { bpw_error ("invalid user name"); return -1; }
  const char *path = bpw_shadow_path ();
  FILE *in = fopen (path, "r");
  if (!in && errno != ENOENT)
    { bpw_error ("open %s: %s", path, strerror (errno)); return -1; }

  struct stat shadow_stat;
  mode_t mode = 0600;
  if (in)
    {
      if (fstat (fileno (in), &shadow_stat) < 0) { fclose (in); return -1; }
      mode = shadow_stat.st_mode & 07777;
    }
  char tmp[512];
  int fd = bpw_temp_open (path, tmp, sizeof tmp, mode);
  if (fd < 0) { if (in) fclose (in); return -1; }
  FILE *out = fdopen (fd, "w");
  if (!out) { close (fd); unlink (tmp); if (in) fclose (in); return -1; }

  long today = (long) (time (NULL) / 86400);
  int found = 0;
  char *line = NULL;
  size_t cap = 0;
  ssize_t n;
  int read_error = 0;
  if (in)
    {
      while ((n = getline (&line, &cap, in)) > 0)
        {
          if (n && line[n - 1] == '\n') line[n - 1] = '\0';
          char *colon = strchr (line, ':');
          if (!colon) { fprintf (out, "%s\n", line); continue; }
          *colon = '\0';
          char *rest = colon + 1;
          char *next = strchr (rest, ':');
          if (strcmp (line, user) == 0)
            {
              found = 1;
              fprintf (out, "%s:%s:%ld%s\n", user, phc, today,
                       next ? strchr (next + 1, ':') ? strchr (next + 1, ':') : "" : ":0:99999:7:::");
            }
          else
            {
              *colon = ':';
              fprintf (out, "%s\n", line);
            }
          (void) next;
        }
      if (ferror (in)) read_error = 1;
      if (fclose (in) != 0) read_error = 1;
    }
  free (line);
  if (!found)
    {
      if (!add_missing)
        {
          fclose (out); unlink (tmp);
          bpw_error ("no shadow entry for %s", user);
          return -1;
        }
      fprintf (out, "%s:%s:%ld:0:99999:7:::\n", user, phc, today);
    }
  int write_error = read_error || ferror (out);
  if (fflush (out) != 0) write_error = 1;
  if (fsync (fd) != 0) write_error = 1;
  if (fclose (out) != 0) write_error = 1;
  if (write_error || rename (tmp, path) != 0)
    { unlink (tmp); bpw_error ("rewrite %s: %s", path, strerror (errno)); return -1; }
  return bpw_fsync_parent (path);
}

static int
bpw_shadow_delete (const char *user)
{
  const char *path = bpw_shadow_path ();
  FILE *in = fopen (path, "r");
  if (!in) return errno == ENOENT ? 0 : -1;
  struct stat st;
  if (fstat (fileno (in), &st) < 0) { fclose (in); return -1; }
  char tmp[512];
  int fd = bpw_temp_open (path, tmp, sizeof tmp, st.st_mode & 07777);
  if (fd < 0) { fclose (in); return -1; }
  FILE *out = fdopen (fd, "w");
  if (!out) { close (fd); unlink (tmp); fclose (in); return -1; }
  char *line = NULL;
  size_t cap = 0;
  ssize_t n;
  while ((n = getline (&line, &cap, in)) > 0)
    {
      char *colon = memchr (line, ':', (size_t) n);
      int match = colon && (size_t) (colon - line) == strlen (user) &&
                  !memcmp (line, user, (size_t) (colon - line));
      if (!match && fwrite (line, 1, (size_t) n, out) != (size_t) n)
        break;
    }
  int bad = ferror (in) || ferror (out);
  free (line);
  if (fclose (in) != 0) bad = 1;
  if (fflush (out) != 0) bad = 1;
  if (fsync (fd) != 0) bad = 1;
  if (fclose (out) != 0) bad = 1;
  if (bad || rename (tmp, path) != 0)
    { unlink (tmp); return -1; }
  return bpw_fsync_parent (path);
}

/* Copy the original bytes, including any embedded NUL, before appending a
   new record.  A nonempty unterminated final row needs a separator. */
static int
bpw_copy_for_append (FILE *in, FILE *out)
{
  unsigned char buf[4096]; size_t n; int last = -1, bad = 0;
  while ((n = fread (buf, 1, sizeof buf, in)) != 0)
    {
      if (fwrite (buf, 1, n, out) != n) bad = 1;
      last = buf[n - 1];
    }
  if (ferror (in)) bad = 1;
  if (last >= 0 && last != '\n' && fputc ('\n', out) == EOF) bad = 1;
  return bad ? -1 : 0;
}

static int
bpw_passwd_add (const bpw_user *u)
{
  if (!bpw_valid_user (u->name)) { bpw_error ("invalid user name"); return -1; }
  bpw_user existing;
  if (bpw_lookup_user (u->name, &existing, "/bin/bash") == 0)
    { bpw_error ("%s already exists", u->name); return -1; }
  const char *path = bpw_passwd_path ();
  FILE *in = fopen (path, "r");
  if (!in && errno != ENOENT)
    { bpw_error ("open %s: %s", path, strerror (errno)); return -1; }
  mode_t mode = 0644;
  if (in)
    {
      struct stat st;
      if (fstat (fileno (in), &st) < 0) { fclose (in); return -1; }
      mode = st.st_mode & 07777;
    }
  char tmp[512];
  int fd = bpw_temp_open (path, tmp, sizeof tmp, mode);
  if (fd < 0) { if (in) fclose (in); return -1; }
  FILE *out = fdopen (fd, "w");
  if (!out) { close (fd); unlink (tmp); if (in) fclose (in); return -1; }
  int read_error = 0;
  if (in)
    {
      if (bpw_copy_for_append (in, out) < 0) read_error = 1;
      if (fclose (in) != 0) read_error = 1;
    }
  fprintf (out, "%s:x:%u:%u:%s:%s:%s\n", u->name, u->uid, u->gid,
           u->gecos, u->home, u->shell);
  int bad = read_error || ferror (out);
  if (fflush (out) != 0) bad = 1;
  if (fsync (fd) != 0) bad = 1;
  if (fclose (out) != 0) bad = 1;
  if (bad || rename (tmp, path) != 0)
    { unlink (tmp); return -1; }
  return bpw_fsync_parent (path);
}

static int
bpw_file_delete_user (const char *path, const char *user)
{
  FILE *in = fopen (path, "r");
  if (!in) return errno == ENOENT ? 0 : -1;
  struct stat st;
  if (fstat (fileno (in), &st) < 0) { fclose (in); return -1; }
  char tmp[512];
  int fd = bpw_temp_open (path, tmp, sizeof tmp, st.st_mode & 07777);
  if (fd < 0) { fclose (in); return -1; }
  FILE *out = fdopen (fd, "w");
  if (!out) { close (fd); unlink (tmp); fclose (in); return -1; }
  char *line = NULL;
  size_t cap = 0;
  ssize_t n;
  while ((n = getline (&line, &cap, in)) > 0)
    {
      char *colon = memchr (line, ':', (size_t) n);
      int match = colon && (size_t) (colon - line) == strlen (user) &&
                  !memcmp (line, user, (size_t) (colon - line));
      if (!match && fwrite (line, 1, (size_t) n, out) != (size_t) n)
        break;
    }
  int bad = ferror (in) || ferror (out);
  free (line);
  if (fclose (in) != 0) bad = 1;
  if (fflush (out) != 0) bad = 1;
  if (fsync (fd) != 0) bad = 1;
  if (fclose (out) != 0) bad = 1;
  if (bad || rename (tmp, path) != 0)
    { unlink (tmp); return -1; }
  return bpw_fsync_parent (path);
}

static int
bpw_group_add_primary (const char *user, unsigned int gid)
{
  const char *path = bpw_group_path ();
  FILE *in = fopen (path, "r");
  if (!in && errno != ENOENT) return -1;
  mode_t mode = 0644;
  if (in)
    {
      struct stat st;
      if (fstat (fileno (in), &st) < 0) { fclose (in); return -1; }
      mode = st.st_mode & 07777;
    }
  char tmp[512];
  int fd = bpw_temp_open (path, tmp, sizeof tmp, mode);
  if (fd < 0) { if (in) fclose (in); return -1; }
  FILE *out = fdopen (fd, "w");
  if (!out) { close (fd); unlink (tmp); if (in) fclose (in); return -1; }
  int read_error = 0;
  if (in)
    {
      if (bpw_copy_for_append (in, out) < 0) read_error = 1;
      if (fclose (in) != 0) read_error = 1;
    }
  fprintf (out, "%s:x:%u:\n", user, gid);
  int bad = read_error || ferror (out);
  if (fflush (out) != 0) bad = 1;
  if (fsync (fd) != 0) bad = 1;
  if (fclose (out) != 0) bad = 1;
  if (bad || rename (tmp, path) != 0)
    { unlink (tmp); return -1; }
  return bpw_fsync_parent (path);
}

/* Cooperative directory locks survive replacement of an account file's
   inode.  Sort by device/inode so writers using multiple directories acquire
   them in the same order.  The bounded wait avoids hanging an interactive
   shell; writers that do not use this protocol are not serialized. */
typedef struct {
  int fd[3];
  dev_t dev[3];
  ino_t ino[3];
  size_t count;
} bpw_dir_locks;

static void
bpw_unlock_dirs (void *arg)
{
  bpw_dir_locks *locks = arg;
  for (size_t i = 0; i < locks->count; i++)
    if (locks->fd[i] >= 0) { close (locks->fd[i]); locks->fd[i] = -1; }
  locks->count = 0;
}

static int
bpw_lock_dirs (bpw_dir_locks *locks, const char **paths, size_t count)
{
  for (size_t i = 0; i < count; i++)
    {
      char parent[512]; struct stat st;
      if (bpw_parent_dir (paths[i], parent, sizeof parent) < 0) return -1;
      int fd = open (parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
      if (fd < 0) return -1;
      if (fstat (fd, &st) < 0 || !S_ISDIR (st.st_mode) ||
          st.st_uid != geteuid () || (st.st_mode & (S_IWGRP | S_IWOTH)))
        { close (fd); errno = EPERM; return -1; }
      int duplicate = 0;
      for (size_t j = 0; j < locks->count; j++)
        if (locks->dev[j] == st.st_dev && locks->ino[j] == st.st_ino)
          { duplicate = 1; break; }
      if (duplicate) { close (fd); continue; }
      size_t at = locks->count++;
      locks->fd[at] = fd; locks->dev[at] = st.st_dev; locks->ino[at] = st.st_ino;
    }
  for (size_t i = 0; i < locks->count; i++)
    for (size_t j = i + 1; j < locks->count; j++)
      if (locks->dev[j] < locks->dev[i] ||
          (locks->dev[j] == locks->dev[i] && locks->ino[j] < locks->ino[i]))
        {
          int fd = locks->fd[i]; dev_t dev = locks->dev[i]; ino_t ino = locks->ino[i];
          locks->fd[i] = locks->fd[j]; locks->dev[i] = locks->dev[j]; locks->ino[i] = locks->ino[j];
          locks->fd[j] = fd; locks->dev[j] = dev; locks->ino[j] = ino;
        }
  for (size_t i = 0; i < locks->count; i++)
    {
      int acquired = 0;
      for (int attempt = 0; attempt < 100; attempt++)
        {
          bpw_check_signals ();
          if (flock (locks->fd[i], LOCK_EX | LOCK_NB) == 0) { acquired = 1; break; }
          if (errno != EWOULDBLOCK && errno != EAGAIN && errno != EINTR) return -1;
          struct timespec delay = { .tv_sec = 0, .tv_nsec = 10000000 };
          (void) nanosleep (&delay, NULL);
        }
      if (!acquired) { errno = EBUSY; return -1; }
    }
  return 0;
}

/* Hard-linked snapshots make rollback independent of RLIMIT_FSIZE.  These
   are operation rollback, not a crash-atomic multi-file transaction. */
typedef struct {
  const char *path;
  char backup[512];
  int present, touched;
  dev_t dev;
  ino_t ino;
} bpw_snapshot;

static int
bpw_snapshot_one (bpw_snapshot *s)
{
  struct stat before, after;
  if (lstat (s->path, &before) < 0)
    return errno == ENOENT ? 0 : -1;
  if (!S_ISREG (before.st_mode)) { errno = EINVAL; return -1; }
  int fd = bpw_temp_open (s->path, s->backup, sizeof s->backup, 0600);
  if (fd < 0) return -1;
  if (close (fd) != 0 || unlink (s->backup) != 0)
    { unlink (s->backup); return -1; }
  if (link (s->path, s->backup) != 0) return -1;
  if (lstat (s->backup, &after) != 0 || !S_ISREG (after.st_mode) ||
      before.st_dev != after.st_dev || before.st_ino != after.st_ino)
    { unlink (s->backup); errno = EAGAIN; return -1; }
  s->present = 1; s->dev = before.st_dev; s->ino = before.st_ino;
  return 0;
}

static int
bpw_snapshot_all (bpw_snapshot *snap, size_t count)
{
  for (size_t i = 0; i < count; i++)
    {
      for (size_t j = 0; j < i; j++)
        if (!strcmp (snap[i].path, snap[j].path)) { errno = EINVAL; goto fail; }
      if (bpw_snapshot_one (&snap[i]) < 0) goto fail;
      for (size_t j = 0; j < i; j++)
        if (snap[i].present && snap[j].present &&
            snap[i].dev == snap[j].dev && snap[i].ino == snap[j].ino)
          { errno = EINVAL; goto fail; }
    }
  return 0;
fail:
  for (size_t i = 0; i < count; i++)
    if (snap[i].present && unlink (snap[i].backup) != 0)
      bpw_error ("remove backup %s failed: %s", snap[i].backup, strerror (errno));
  return -1;
}

static int
bpw_snapshot_finish (bpw_snapshot *snap, size_t count, int restore)
{
  int bad = 0;
  for (size_t i = 0; i < count; i++)
    {
      if (restore && snap[i].touched)
        {
          if (snap[i].present)
            {
              struct stat current;
              /* rename of two names for the same inode is a no-op; remove
                 the backup explicitly if no replacement happened. */
              if (lstat (snap[i].path, &current) == 0 &&
                  current.st_dev == snap[i].dev && current.st_ino == snap[i].ino)
                {
                  if (unlink (snap[i].backup) != 0)
                    { bpw_error ("remove backup %s failed: %s", snap[i].backup, strerror (errno)); bad = 1; continue; }
                }
              else if (rename (snap[i].backup, snap[i].path) != 0)
                { bpw_error ("restore %s failed; backup retained at %s", snap[i].path, snap[i].backup); bad = 1; continue; }
              snap[i].present = 0;
            }
          else if (unlink (snap[i].path) != 0 && errno != ENOENT)
            { bpw_error ("remove newly created %s failed: %s", snap[i].path, strerror (errno)); bad = 1; continue; }
          if (bpw_fsync_parent (snap[i].path) != 0)
            { bpw_error ("sync restored %s failed: %s", snap[i].path, strerror (errno)); bad = 1; }
        }
      if (snap[i].present)
        {
          if (unlink (snap[i].backup) != 0)
            { bpw_error ("remove backup %s failed: %s", snap[i].backup, strerror (errno)); bad = 1; }
          else if (bpw_fsync_parent (snap[i].path) != 0)
            { bpw_error ("sync backup cleanup for %s failed: %s", snap[i].path, strerror (errno)); bad = 1; }
        }
    }
  return bad ? -1 : 0;
}

typedef struct {
  bpw_snapshot *snap;
  size_t count;
  int active;
} bpw_unwind_snapshot;

static void
bpw_snapshot_unwind (void *arg)
{
  bpw_unwind_snapshot *state = arg;
  if (state->active) { state->active = 0; (void) bpw_snapshot_finish (state->snap, state->count, 1); }
}

/* The shadow file or the hash is no longer the one in AUTH. */
#define BPW_AUTH_CHANGED (-2)

/* A shadow rewrite can fail after rename (for example on directory fsync).
   Keep the old file until that outcome is known.  Nothing is written, and
   nothing is said, when BPW_AUTH_CHANGED is returned. */
static int
bpw_shadow_set_transaction_checked (const char *user, const char *phc,
                                    int add_missing, const bpw_auth_snapshot *auth)
{
  const char *paths[] = { bpw_shadow_path () };
  bpw_dir_locks locks = { 0 };
  int rc = -1;
  int attempted = 0;   /* the snapshot links the files: ctime changes */
  begin_unwind_frame ("passwd mutation lock");
  add_unwind_protect (bpw_unlock_dirs, &locks);
  if (bpw_lock_dirs (&locks, paths, 1) < 0)
    { bpw_error ("cannot lock account directory: %s", strerror (errno)); goto done; }
  bpw_user existing;
  if (!bpw_valid_user (user) || bpw_lookup_user (user, &existing, "/bin/bash") < 0) goto done;
  if (auth)
    {
      char current[512] = { 0 };
      bpw_auth_snapshot now = { .fd = -1 };
      int read_rc = bpw_shadow_phc_capture (user, current, sizeof current, &now);
      int same = read_rc == 0 && auth->fd >= 0 &&
                 now.dev == auth->dev && now.ino == auth->ino &&
                 strcmp (current, auth->phc) == 0;
      if (now.fd >= 0) close (now.fd);
      bpw_wipe (current, sizeof current);
      if (!same) { rc = BPW_AUTH_CHANGED; goto done; }
    }
  bpw_snapshot snap[1] = { { .path = paths[0] } };
  bpw_unwind_snapshot cleanup = { .snap = snap, .count = 1, .active = 1 };
  add_unwind_protect (bpw_snapshot_unwind, &cleanup);
  attempted = 1;
  if (bpw_snapshot_all (snap, 1) < 0) { cleanup.active = 0; goto done; }
  snap[0].touched = 1;
  rc = bpw_shadow_set (user, phc, add_missing);
  if (bpw_snapshot_finish (snap, 1, rc != 0) < 0 && rc == 0)
    { bpw_error ("shadow update committed but backup cleanup failed"); rc = -1; }
  cleanup.active = 0;
done:
  run_unwind_frame ("passwd mutation lock");
  if (attempted) bpw_republish ();   /* committed or rolled back */
  return rc;
}

static int
bpw_shadow_set_transaction (const char *user, const char *phc, int add_missing)
{
  return bpw_shadow_set_transaction_checked (user, phc, add_missing, NULL);
}

static int
bpw_create_account (const bpw_user *u, const char *phc, int create_group)
{
  const char *paths[] = { bpw_passwd_path (), bpw_shadow_path (), bpw_group_path () };
  bpw_dir_locks locks = { 0 };
  int rc = -1;
  int attempted = 0;   /* the snapshot links the files: ctime changes */
  begin_unwind_frame ("passwd mutation lock");
  add_unwind_protect (bpw_unlock_dirs, &locks);
  if (bpw_lock_dirs (&locks, paths, 3) < 0)
    { bpw_error ("cannot lock account directory: %s", strerror (errno)); goto done; }
  /* Allocation occurred before the password was read. Recheck under the
     lock so two cooperating writers cannot install the same uid or gid. */
  int used = bpw_id_in_file (paths[0], u->uid, 0);
  int group_exists = bpw_id_in_file (paths[2], u->gid, 1);
  if (used != 0 || group_exists < 0 || (!!group_exists == !!create_group))
    { bpw_error ("account ids changed or are already in use"); goto done; }
  bpw_snapshot snap[3] = { { .path = paths[0] }, { .path = paths[1] }, { .path = paths[2] } };
  size_t count = create_group ? 3 : 2;
  bpw_unwind_snapshot cleanup = { .snap = snap, .count = count, .active = 1 };
  add_unwind_protect (bpw_snapshot_unwind, &cleanup);
  attempted = 1;
  if (bpw_snapshot_all (snap, count) < 0) { cleanup.active = 0; goto done; }
  snap[0].touched = 1;
  if (bpw_passwd_add (u) < 0) goto rollback;
  if (create_group)
    {
      snap[2].touched = 1;
      if (bpw_group_add_primary (u->name, u->gid) < 0) goto rollback;
    }
  snap[1].touched = 1;
  if (bpw_shadow_set (u->name, phc, 1) < 0) goto rollback;
  rc = 0;
rollback:
  if (bpw_snapshot_finish (snap, count, rc != 0) < 0 && rc == 0)
    { bpw_error ("account creation committed but backup cleanup failed"); rc = -1; }
  cleanup.active = 0;
done:
  run_unwind_frame ("passwd mutation lock");
  if (attempted) bpw_republish ();   /* committed or rolled back */
  return rc;
}

static int
bpw_read_fd_all (int fd, unsigned char **out, size_t *out_len)
{
  size_t cap = 128, len = 0;
  unsigned char *buf = malloc (cap);
  if (!buf) return -1;
  for (;;)
    {
      if (len == cap)
        {
          if (cap >= BPW_MAX_PASSWORD) { free (buf); errno = E2BIG; return -1; }
          cap *= 2;
          if (cap > BPW_MAX_PASSWORD) cap = BPW_MAX_PASSWORD;
          unsigned char *n = realloc (buf, cap);
          if (!n) { free (buf); return -1; }
          buf = n;
        }
      ssize_t r = read (fd, buf + len, cap - len);
      if (r < 0) { if (errno == EINTR) continue; free (buf); return -1; }
      if (r == 0) break;
      len += (size_t) r;
    }
  while (len && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) len--;
  *out = buf;
  *out_len = len;
  return 0;
}

/* Bash may longjmp from QUIT. Register ownership before changing the tty,
   and restore it before Bash runs an interrupt handler or trap. */
typedef struct {
  int fd, have_termios;
  struct termios saved;
  unsigned char *buf;
  bpw_secret_ref *secret;
} bpw_tty_session;

static void
bpw_tty_cleanup (void *arg)
{
  bpw_tty_session *s = arg;
  if (s->have_termios) (void) tcsetattr (s->fd, TCSANOW, &s->saved);
  if (s->fd >= 0 && s->fd != STDIN_FILENO) close (s->fd);
  bpw_release_tty_password (s->buf);
  if (s->secret) bpw_secret_clear (s->secret);
}

static int
bpw_tty_open (bpw_tty_session *s, const char *prompt)
{
  /* Noninteractive Bash may still have default terminating dispositions.
     Like read -s, arrange deferred signal handling before changing the tty. */
  initialize_terminating_signals ();
  s->fd = open ("/dev/tty", O_RDWR | O_CLOEXEC);
  if (s->fd < 0)
    {
      if (!isatty (STDIN_FILENO))
        { bpw_error ("stdin is not a tty"); return -1; }
      s->fd = STDIN_FILENO;
    }
  if (tcgetattr (s->fd, &s->saved) < 0) return -1;
  s->have_termios = 1;
  {
    /* The terminal keeps editing the line, so erase and kill work and
       Ctrl-D ends the input. */
    struct termios newt = s->saved;
    newt.c_lflag &= ~(ECHO | ECHONL);
    newt.c_lflag |= ICANON;
    if (tcsetattr (s->fd, TCSAFLUSH, &newt) < 0) return -1;
  }
  if (prompt && *prompt)
    (void) write (s->fd == STDIN_FILENO ? STDERR_FILENO : s->fd, prompt, strlen (prompt));
  return 0;
}

static int
bpw_read_tty_password (const char *prompt, unsigned char **out, size_t *out_len)
{
  bpw_tty_session s = { .fd = -1 };
  size_t len = 0;
  int err = 0;
  begin_unwind_frame ("passwd tty");
  add_unwind_protect (bpw_tty_cleanup, &s);
  if (bpw_tty_open (&s, prompt) < 0) { err = errno; goto done; }
  s.buf = bpw_private_map (BPW_MAX_PASSWORD);
  if (!s.buf) { err = errno; goto newline; }
  for (;;)
    {
      unsigned char c;
      bpw_check_signals ();
      ssize_t r = read (s.fd, &c, 1);
      int read_errno = errno;
      if (terminating_signal || interrupt_state == 1) bpw_wipe (&c, sizeof c);
      bpw_check_signals ();
      if (r < 0) { if (read_errno == EINTR) continue; err = read_errno; break; }
      if (r == 0) { err = EIO; break; }
      if (c == '\n' || c == '\r') break;
      if (len >= BPW_MAX_PASSWORD) { err = E2BIG; break; }
      s.buf[len++] = c;
    }
newline:
  if (s.have_termios)
    {
      if (tcsetattr (s.fd, TCSANOW, &s.saved) < 0) { if (!err) err = errno; }
      else s.have_termios = 0;
    }
  (void) write (s.fd == STDIN_FILENO ? STDERR_FILENO : s.fd, "\n", 1);
  if (!err) { *out = s.buf; *out_len = len; s.buf = NULL; }
done:
  run_unwind_frame ("passwd tty");
  if (err) { errno = err; return -1; }
  return 0;
}

static int
bpw_read_tty_secret_common (const char *prompt, bpw_secret_ref *secret,
                            size_t *out_len)
{
  bpw_tty_session s = { .fd = -1, .secret = secret };
  size_t len = 0;
  int err = 0;
  begin_unwind_frame ("passwd tty secret");
  add_unwind_protect (bpw_tty_cleanup, &s);
  if (bpw_tty_open (&s, prompt) < 0) { err = errno; goto done; }
  for (;;)
    {
      unsigned char c = 0;
      bpw_check_signals ();
      ssize_t r = read (s.fd, &c, 1);
      int read_errno = errno;
      if (terminating_signal || interrupt_state == 1) bpw_wipe (&c, sizeof c);
      bpw_check_signals ();
      if (r < 0) { if (read_errno == EINTR) continue; err = read_errno; break; }
      if (r == 0) { err = EIO; bpw_wipe (&c, sizeof c); break; }
      if (c == '\n' || c == '\r') { bpw_wipe (&c, sizeof c); break; }
      if (len >= BPW_MAX_PASSWORD) { err = E2BIG; bpw_wipe (&c, sizeof c); break; }
      if (bpw_secret_write (secret, &c, 1) < 0)
        { err = errno; bpw_wipe (&c, sizeof c); break; }
      bpw_wipe (&c, sizeof c);
      len++;
    }
  if (s.have_termios)
    {
      if (tcsetattr (s.fd, TCSANOW, &s.saved) < 0) { if (!err) err = errno; }
      else s.have_termios = 0;
    }
  (void) write (s.fd == STDIN_FILENO ? STDERR_FILENO : s.fd, "\n", 1);
  if (!err && bpw_secret_seal (secret) < 0) err = errno;
  if (!err) { *out_len = len; s.secret = NULL; }
done:
  run_unwind_frame ("passwd tty secret");
  if (err) { errno = err; return -1; }
  return 0;
}

static int
bpw_read_tty_secret (const char *prompt, bpw_secret_ref *secret, size_t *out_len)
{
  int nr = bpw_secret_new (secret);
  return nr ? nr : bpw_read_tty_secret_common (prompt, secret, out_len);
}

static int
bpw_read_tty_secret_on_auth_fd (int auth_fd, const char *prompt,
                                bpw_secret_ref *secret, size_t *out_len)
{
  int nr = bpw_secret_new_on_fd (auth_fd, secret);
  return nr ? nr : bpw_read_tty_secret_common (prompt, secret, out_len);
}

static int
bpw_read_fd_secret (int input_fd, bpw_secret_ref *secret, size_t *out_len)
{
  int nr = bpw_secret_new (secret);
  if (nr)
    return nr;

  size_t len = 0, pending_eol = 0;
  int err = 0;
  for (;;)
    {
      unsigned char c = 0;
      ssize_t r = read (input_fd, &c, 1);
      if (r < 0) { if (errno == EINTR) continue; err = errno; break; }
      if (r == 0)
        {
          bpw_wipe (&c, sizeof c);
          break;
        }
      if (c == '\n' || c == '\r')
        {
          if (len + pending_eol >= BPW_MAX_PASSWORD)
            { err = E2BIG; bpw_wipe (&c, sizeof c); break; }
          pending_eol++;
          bpw_wipe (&c, sizeof c);
          continue;
        }
      while (pending_eol)
        {
          unsigned char nl = '\n';
          if (bpw_secret_write (secret, &nl, 1) < 0)
            { err = errno; bpw_wipe (&nl, sizeof nl); break; }
          bpw_wipe (&nl, sizeof nl);
          len++;
          pending_eol--;
        }
      if (err) { bpw_wipe (&c, sizeof c); break; }
      if (len >= BPW_MAX_PASSWORD) { err = E2BIG; bpw_wipe (&c, sizeof c); break; }
      if (bpw_secret_write (secret, &c, 1) < 0)
        { err = errno; bpw_wipe (&c, sizeof c); break; }
      bpw_wipe (&c, sizeof c);
      len++;
    }

  if (err)
    {
      bpw_secret_clear (secret);
      errno = err;
      return -1;
    }
  if (bpw_secret_seal (secret) < 0)
    {
      int saved = errno;
      bpw_secret_clear (secret);
      errno = saved;
      return -1;
    }
  *out_len = len;
  return 0;
}

typedef struct { int fd; bpw_secret_ref *first; } bpw_confirmation;

static void
bpw_confirmation_cleanup (void *arg)
{
  bpw_confirmation *c = arg;
  bpw_secret_clear (c->first);
  close (c->fd);
}

static int
bpw_read_new_password_secret (bpw_secret_ref *secret, size_t *out_len)
{
  int auth_fd = bpw_auth_open_optional ();
  if (auth_fd < 0)
    return bpw_kernel_secrets_required () ? -1 : -2;

  bpw_secret_ref a = { -1, 0, 0 }, b = { -1, 0, 0 };
  size_t al = 0, bl = 0;
  bpw_confirmation confirmation = { auth_fd, &a };
  begin_unwind_frame ("passwd secret confirmation");
  add_unwind_protect (bpw_confirmation_cleanup, &confirmation);
  int ar = bpw_read_tty_secret_on_auth_fd (auth_fd, "New password: ", &a, &al);
  if (ar)
    {
      run_unwind_frame ("passwd secret confirmation");
      return ar;
    }
  int br = bpw_read_tty_secret_on_auth_fd (auth_fd, "Retype new password: ", &b, &bl);
  if (br)
    {
      run_unwind_frame ("passwd secret confirmation");
      return br;
    }
  int same = (al == bl) ? bpw_secret_same (&a, &b) : 0;
  bpw_secret_clear (&b);
  if (same != 1)
    {
      run_unwind_frame ("passwd secret confirmation");
      if (same < 0)
        bpw_error ("kernel secret compare: %s", strerror (errno));
      else
        bpw_error ("passwords do not match");
      return -1;
    }
  if (al == 0)
    {
      run_unwind_frame ("passwd secret confirmation");
      bpw_error ("empty password rejected");
      return -1;
    }
  discard_unwind_frame ("passwd secret confirmation");
  a.owns_fd = 1;
  *secret = a;
  *out_len = al;
  return 0;
}

static int
bpw_hash_secret_ref (bpw_secret_ref *secret, char *out, size_t outsz)
{
  unsigned char *pw = NULL;
  size_t pw_len = 0;
  if (bpw_secret_export_once (secret, &pw, &pw_len) < 0)
    return -1;
  int rc = bpw_hash_secret (pw, pw_len, out, outsz);
  bpw_release_tty_password (pw);
  return rc;
}

static int
bpw_verify_user_secret_ref (const char *user, bpw_secret_ref *secret)
{
  unsigned char *pw = NULL;
  size_t pw_len = 0;
  if (bpw_secret_export_once (secret, &pw, &pw_len) < 0)
    return 2;
  int rc = bpw_verify_user_buf (user, pw, pw_len);
  bpw_release_tty_password (pw);
  return rc;
}

static int
bpw_verify_user_buf (const char *user, const unsigned char *pw, size_t pw_len)
{
  if (bpw_check_lockout (user) < 0) return 1;
  char phc[512];
  if (bpw_shadow_phc (user, phc, sizeof phc) != 0) return 2;
  int r = bpw_verify_secret (pw, pw_len, phc);
  if (r == 0) bpw_record_success (user);
  else if (r == 1) bpw_record_failure (user);
  return r == 0 ? 0 : (r == 1 ? 1 : 2);
}

static int
bpw_verify_cmd (WORD_LIST *args)
{
  if (!args) { bpw_error ("verify needs USER"); return EX_USAGE; }
  const char *user = args->word->word;
  bpw_secret_ref secret = { -1, 0, 0 };
  size_t secret_len = 0;
  int sr = bpw_read_tty_secret ("Password: ", &secret, &secret_len);
  if (sr == 0)
    {
      int rc = bpw_verify_user_secret_ref (user, &secret);
      bpw_secret_clear (&secret);
      return rc == 0 ? EXECUTION_SUCCESS : (rc == 1 ? EXECUTION_FAILURE : EX_USAGE);
    }
  if (sr != -2)
    {
      bpw_error ("password read: %s", strerror (errno));
      return EXECUTION_FAILURE;
    }
  unsigned char *pw = NULL;
  size_t pw_len = 0;
  if (bpw_read_tty_password ("Password: ", &pw, &pw_len) < 0)
    { bpw_error ("password read: %s", strerror (errno)); return EXECUTION_FAILURE; }
  int rc = bpw_verify_user_buf (user, pw, pw_len);
  bpw_release_tty_password (pw);
  return rc == 0 ? EXECUTION_SUCCESS : (rc == 1 ? EXECUTION_FAILURE : EX_USAGE);
}

static int
bpw_verify_fd_cmd (WORD_LIST *args)
{
  if (!args || !args->next) { bpw_error ("verify-fd needs USER FD"); return EX_USAGE; }
  const char *user = args->word->word;
  int fd = atoi (args->next->word->word);
  if (fd < 0) { bpw_error ("bad fd"); return EX_USAGE; }
  bpw_secret_ref secret = { -1, 0, 0 };
  size_t secret_len = 0;
  int sr = bpw_read_fd_secret (fd, &secret, &secret_len);
  if (sr == 0)
    {
      int rc = bpw_verify_user_secret_ref (user, &secret);
      bpw_secret_clear (&secret);
      return rc == 0 ? EXECUTION_SUCCESS : (rc == 1 ? EXECUTION_FAILURE : EX_USAGE);
    }
  if (sr != -2)
    { bpw_error ("fd read: %s", strerror (errno)); return EXECUTION_FAILURE; }
  unsigned char *pw = NULL;
  size_t pw_len = 0;
  if (bpw_read_fd_all (fd, &pw, &pw_len) < 0)
    { bpw_error ("fd read: %s", strerror (errno)); return EXECUTION_FAILURE; }
  int rc = bpw_verify_user_buf (user, pw, pw_len);
  bpw_wipe (pw, pw_len);
  free (pw);
  return rc == 0 ? EXECUTION_SUCCESS : (rc == 1 ? EXECUTION_FAILURE : EX_USAGE);
}

/* Modify only the password field; preserve all aging fields and refuse
   missing users and an unlock that would leave an empty password. */
static int
bpw_lock_change (const char *user, int unlock)
{
  const char *path = bpw_shadow_path ();
  FILE *in = fopen (path, "r");
  if (!in) { bpw_error ("cannot open %s: %s", path, strerror (errno)); return EXECUTION_FAILURE; }
  struct stat st;
  if (fstat (fileno (in), &st) < 0) { fclose (in); return EXECUTION_FAILURE; }
  char tmp[512];
  int fd = bpw_temp_open (path, tmp, sizeof tmp, st.st_mode & 07777);
  if (fd < 0) { fclose (in); return EXECUTION_FAILURE; }
  FILE *out = fdopen (fd, "w");
  if (!out) { close (fd); unlink (tmp); fclose (in); return EXECUTION_FAILURE; }
  char *line = NULL; size_t cap = 0; ssize_t n; int found = 0, bad = 0;
  while ((n = getline (&line, &cap, in)) >= 0)
    {
      char *c = memchr (line, ':', (size_t) n);
      if (c && (size_t) (c - line) == strlen (user) &&
          memcmp (line, user, (size_t) (c - line)) == 0)
        {
          char *hash = c + 1, *end = memchr (hash, ':', (size_t) (line + n - hash));
          found = 1;
          if (!end || (unlock && (hash == end || hash[0] == '*' || (hash[0] == '!' && hash + 1 == end))))
            {
              if (!end)
                bpw_error ("malformed shadow entry for %s", user);
              else if (hash[0] == '*')
                bpw_error ("the password of %s is disabled and cannot be unlocked", user);
              else
                bpw_error ("unlocking the password would result in a passwordless account.\n"
                               "You should set a password with usermod -p to unlock the password of this account.");
              bad = 1; break;
            }
          if (fwrite (line, 1, (size_t) (hash - line), out) != (size_t) (hash - line)) bad = 1;
          if (!unlock && hash[0] != '!') fputc ('!', out);
          if (unlock && hash[0] == '!') hash++;
          if (fwrite (hash, 1, (size_t) (line + n - hash), out) != (size_t) (line + n - hash)) bad = 1;
        }
      else if (fwrite (line, 1, (size_t) n, out) != (size_t) n) bad = 1;
    }
  if (ferror (in) || ferror (out)) bad = 1;
  free (line);
  if (fclose (in) != 0) bad = 1;
  if (fflush (out) != 0 || fsync (fd) != 0) bad = 1;
  if (fclose (out) != 0) bad = 1;
  if (!bad && !found) bpw_error ("no shadow entry for %s", user);
  if (bad || !found || rename (tmp, path) != 0)
    { unlink (tmp); return EXECUTION_FAILURE; }
  if (bpw_fsync_parent (path) != 0)
    { bpw_error ("cannot sync %s: %s", path, strerror (errno)); return EXECUTION_FAILURE; }
  return EXECUTION_SUCCESS;
}

static int
bpw_lock_transaction (const char *user, int unlock)
{
  const char *paths[] = { bpw_shadow_path () };
  bpw_dir_locks locks = { 0 };
  int rc = EXECUTION_FAILURE;
  int attempted = 0;   /* the snapshot links the files: ctime changes */
  begin_unwind_frame ("passwd mutation lock");
  add_unwind_protect (bpw_unlock_dirs, &locks);
  if (bpw_lock_dirs (&locks, paths, 1) < 0)
    { bpw_error ("cannot lock account directory: %s", strerror (errno)); goto done; }
  bpw_user existing;
  if (bpw_lookup_user (user, &existing, "/bin/bash") < 0) goto done;
  bpw_snapshot snap[1] = { { .path = paths[0] } };
  bpw_unwind_snapshot cleanup = { .snap = snap, .count = 1, .active = 1 };
  add_unwind_protect (bpw_snapshot_unwind, &cleanup);
  attempted = 1;
  if (bpw_snapshot_all (snap, 1) < 0) { cleanup.active = 0; goto done; }
  snap[0].touched = 1;
  rc = bpw_lock_change (user, unlock);
  if (bpw_snapshot_finish (snap, 1, rc != EXECUTION_SUCCESS) < 0 && rc == EXECUTION_SUCCESS)
    { bpw_error ("lock update committed but backup cleanup failed"); rc = EXECUTION_FAILURE; }
  cleanup.active = 0;
done:
  run_unwind_frame ("passwd mutation lock");
  if (attempted) bpw_republish ();   /* committed or rolled back */
  return rc;
}

static int
bpw_lock_cmd (WORD_LIST *args)
{
  if (!args || args->next) { bpw_error ("lock needs USER"); return EX_USAGE; }
  return bpw_lock_transaction (args->word->word, 0);
}

static int
bpw_unlock_cmd (WORD_LIST *args)
{
  if (!args || args->next) { bpw_error ("unlock needs USER"); return EX_USAGE; }
  return bpw_lock_transaction (args->word->word, 1);
}

/* Aging fields passwd -n/-x/-w/-i set (r95-q-006), in shadow field order
   3..6.  -1 clears a field, as shadow-utils writes it. */
enum { BPW_AGE_MIN, BPW_AGE_MAX, BPW_AGE_WARN, BPW_AGE_INACT, BPW_AGE_COUNT };

typedef struct {
  int set[BPW_AGE_COUNT];
  long long value[BPW_AGE_COUNT];
} bpw_aging;

/* The password actions of passwd's options; any number may be given. */
enum { BPW_ACT_DELETE = 1, BPW_ACT_UNLOCK = 2, BPW_ACT_LOCK = 4, BPW_ACT_EXPIRE = 8 };

/* Exit status of an unlock that would leave no password (E_FAILURE). */
#define BPW_UNLOCK_REFUSED 3

/* Rewrite USER's shadow row for passwd's options as shadow-utils 4.17
   does (r95-q-006, r95-q-007), in its order: -d empties the password,
   then -u drops one leading '!' (refused with status 3 and nothing
   written when the field is then exactly "!"), then -l adds a '!' unless
   the field already starts with one.  The last-change day becomes
   today, or 0 with -e, and the requested aging fields are set.  Every
   other row and field is copied unchanged. */
static int
bpw_option_change (const char *user, int actions, const bpw_aging *ag)
{
  const char *path = bpw_shadow_path ();
  FILE *in = fopen (path, "r");
  if (!in) { bpw_error ("cannot open %s: %s", path, strerror (errno)); return EXECUTION_FAILURE; }
  struct stat st;
  if (fstat (fileno (in), &st) < 0) { fclose (in); return EXECUTION_FAILURE; }
  char tmp[512];
  int fd = bpw_temp_open (path, tmp, sizeof tmp, st.st_mode & 07777);
  if (fd < 0) { fclose (in); return EXECUTION_FAILURE; }
  FILE *out = fdopen (fd, "w");
  if (!out) { close (fd); unlink (tmp); fclose (in); return EXECUTION_FAILURE; }
  long today = (long) (time (NULL) / 86400);
  char *line = NULL; size_t cap = 0; ssize_t n; int found = 0, bad = 0, refused = 0;
  size_t ulen = strlen (user);
  while ((n = getline (&line, &cap, in)) >= 0)
    {
      char *c = memchr (line, ':', (size_t) n);
      if (found || !c || (size_t) (c - line) != ulen || memcmp (line, user, ulen) != 0)
        {
          if (fwrite (line, 1, (size_t) n, out) != (size_t) n) bad = 1;
          continue;
        }
      found = 1;
      int newline = n > 0 && line[n - 1] == '\n';
      if (newline) line[--n] = '\0';
      if (memchr (line, '\0', (size_t) n))
        { bpw_error ("malformed shadow entry for %s", user); bad = 1; break; }
      char *field[9] = { NULL }, *rest = line;
      int nf = 0;
      while (rest && nf < 9)
        field[nf++] = strsep (&rest, ":");
      if (rest || nf < 2)
        { bpw_error ("malformed shadow entry for %s", user); bad = 1; break; }
      char *pw = field[1];
      if (actions & BPW_ACT_DELETE) pw = "";
      if ((actions & BPW_ACT_UNLOCK) && pw[0] == '!')
        {
          if (!pw[1])
            {
              bpw_error ("unlocking the password would result in a passwordless account.\n"
                             "You should set a password with usermod -p to unlock the password of this account.");
              refused = 1; break;
            }
          pw++;
        }
      int add_lock = (actions & BPW_ACT_LOCK) && pw[0] != '!';
      field[1] = pw;
      char num[BPW_AGE_COUNT][24], last[24];
      snprintf (last, sizeof last, "%ld", (actions & BPW_ACT_EXPIRE) ? 0L : today);
      field[2] = last;
      for (int i = 0; i < BPW_AGE_COUNT; i++)
        if (ag->set[i])
          {
            if (ag->value[i] < 0) num[i][0] = '\0';
            else snprintf (num[i], sizeof num[i], "%lld", ag->value[i]);
            field[3 + i] = num[i];
          }
      for (int i = 0; i < 9; i++)
        if (fprintf (out, "%s%s%s", i ? ":" : "", i == 1 && add_lock ? "!" : "",
                     field[i] ? field[i] : "") < 0) bad = 1;
      if (newline && fputc ('\n', out) == EOF) bad = 1;
    }
  if (ferror (in) || ferror (out)) bad = 1;
  if (line) bpw_wipe (line, cap);
  free (line);
  if (fclose (in) != 0) bad = 1;
  if (fflush (out) != 0 || fsync (fd) != 0) bad = 1;
  if (fclose (out) != 0) bad = 1;
  if (!bad && !refused && !found) bpw_error ("no shadow entry for %s", user);
  if (refused || bad || !found || rename (tmp, path) != 0)
    { unlink (tmp); return refused ? BPW_UNLOCK_REFUSED : EXECUTION_FAILURE; }
  if (bpw_fsync_parent (path) != 0)
    { bpw_error ("cannot sync %s: %s", path, strerror (errno)); return EXECUTION_FAILURE; }
  return EXECUTION_SUCCESS;
}

/* The option change under the account lock and shadow snapshot, as
   bpw_lock_transaction does; republished whether committed or rolled back. */
static int
bpw_option_transaction (const char *user, int actions, const bpw_aging *ag)
{
  const char *paths[] = { bpw_shadow_path () };
  bpw_dir_locks locks = { 0 };
  int rc = EXECUTION_FAILURE;
  int attempted = 0;   /* the snapshot links the files: ctime changes */
  begin_unwind_frame ("passwd mutation lock");
  add_unwind_protect (bpw_unlock_dirs, &locks);
  if (bpw_lock_dirs (&locks, paths, 1) < 0)
    { bpw_error ("cannot lock account directory: %s", strerror (errno)); goto done; }
  bpw_user existing;
  if (!bpw_valid_user (user) || bpw_lookup_user (user, &existing, "/bin/bash") < 0)
    { bpw_error ("user '%s' does not exist", user); goto done; }
  bpw_snapshot snap[1] = { { .path = paths[0] } };
  bpw_unwind_snapshot cleanup = { .snap = snap, .count = 1, .active = 1 };
  add_unwind_protect (bpw_snapshot_unwind, &cleanup);
  attempted = 1;
  if (bpw_snapshot_all (snap, 1) < 0) { cleanup.active = 0; goto done; }
  snap[0].touched = 1;
  rc = bpw_option_change (user, actions, ag);
  if (bpw_snapshot_finish (snap, 1, rc != EXECUTION_SUCCESS) < 0 && rc == EXECUTION_SUCCESS)
    { bpw_error ("shadow update committed but backup cleanup failed"); rc = EXECUTION_FAILURE; }
  cleanup.active = 0;
done:
  run_unwind_frame ("passwd mutation lock");
  if (attempted) bpw_republish ();   /* committed or rolled back */
  return rc;
}

/* A same-named group is private only if its gid is the deleted user's
   primary gid and no other account or member still uses it. */
static int
bpw_other_primary_gid (const char *user, unsigned int gid)
{
  FILE *f = fopen (bpw_passwd_path (), "r");
  if (!f) return -1;
  char *line = NULL; size_t cap = 0; int shared = 0;
  while (getline (&line, &cap, f) >= 0)
    {
      char *fields[7]; unsigned int id;
      if (bpw_passwd_fields (line, fields) < 0 ||
          bpw_parse_id (fields[3], &id) < 0)
        { shared = 1; break; }
      if (strcmp (fields[0], user) && id == gid) { shared = 1; break; }
    }
  if (ferror (f)) shared = -1;
  free (line); if (fclose (f) != 0) shared = -1;
  return shared;
}

static int
bpw_group_delete_user (const char *user, unsigned int gid, int shared_gid)
{
  const char *path = bpw_group_path ();
  FILE *in = fopen (path, "r");
  if (!in) return errno == ENOENT ? 0 : -1;
  struct stat st;
  if (fstat (fileno (in), &st) < 0) { fclose (in); return -1; }
  char tmp[512]; int fd = bpw_temp_open (path, tmp, sizeof tmp, st.st_mode & 07777);
  if (fd < 0) { fclose (in); return -1; }
  FILE *out = fdopen (fd, "w");
  if (!out) { close (fd); unlink (tmp); fclose (in); return -1; }
  char *line = NULL; size_t cap = 0; ssize_t n; int bad = 0;
  while ((n = getline (&line, &cap, in)) >= 0)
    {
      char *c1 = memchr (line, ':', (size_t) n);
      char *c2 = c1 ? memchr (c1 + 1, ':', (size_t) (line + n - c1 - 1)) : NULL;
      char *c3 = c2 ? memchr (c2 + 1, ':', (size_t) (line + n - c2 - 1)) : NULL;
      if (!c3) { if (fwrite (line, 1, (size_t) n, out) != (size_t) n) bad = 1; continue; }
      char saved = *c3; *c3 = 0; unsigned int group_gid;
      int same_gid = bpw_parse_id (c2 + 1, &group_gid) == 0 && group_gid == gid;
      *c3 = saved;
      char *end = line + n;
      if (end > c3 + 1 && end[-1] == '\n') end--;
      int has_user = 0, other_members = 0;
      for (char *p = c3 + 1; p < end; )
        {
          char *q = memchr (p, ',', (size_t) (end - p));
          if (!q) q = end;
          if ((size_t) (q - p) == strlen (user) && !memcmp (p, user, (size_t) (q - p))) has_user = 1;
          else if (q != p) other_members = 1;
          p = q < end ? q + 1 : end;
        }
      if (!shared_gid && !other_members && same_gid &&
          (size_t) (c1 - line) == strlen (user) && !memcmp (line, user, strlen (user)))
        continue;
      if (!has_user)
        { if (fwrite (line, 1, (size_t) n, out) != (size_t) n) bad = 1; continue; }
      if (fwrite (line, 1, (size_t) (c3 + 1 - line), out) != (size_t) (c3 + 1 - line)) bad = 1;
      int first = 1;
      for (char *p = c3 + 1; p < end; )
        {
          char *q = memchr (p, ',', (size_t) (end - p));
          if (!q) q = end;
          if ((size_t) (q - p) != strlen (user) || memcmp (p, user, (size_t) (q - p)))
            { if (!first) fputc (',', out); if (fwrite (p, 1, (size_t) (q - p), out) != (size_t) (q - p)) bad = 1; first = 0; }
          p = q < end ? q + 1 : end;
        }
      if (end < line + n) fputc ('\n', out);
    }
  if (ferror (in) || ferror (out)) bad = 1;
  free (line); if (fclose (in) != 0) bad = 1;
  if (fflush (out) != 0) bad = 1;
  if (fsync (fd) != 0) bad = 1;
  if (fclose (out) != 0) bad = 1;
  if (bad || rename (tmp, path) != 0) { unlink (tmp); return -1; }
  return bpw_fsync_parent (path);
}

static int
bpw_delete_cmd (WORD_LIST *args)
{
  if (!args || args->next) { bpw_error ("delete needs USER"); return EX_USAGE; }
  const char *user = args->word->word;
  const char *paths[] = { bpw_passwd_path (), bpw_shadow_path (), bpw_group_path () };
  bpw_dir_locks locks = { 0 }; bpw_user existing;
  int rc = EXECUTION_FAILURE;
  int attempted = 0;   /* the snapshot links the files: ctime changes */
  begin_unwind_frame ("passwd mutation lock");
  add_unwind_protect (bpw_unlock_dirs, &locks);
  if (bpw_lock_dirs (&locks, paths, 3) < 0)
    { bpw_error ("cannot lock account directory: %s", strerror (errno)); goto done; }
  if (bpw_lookup_user (user, &existing, "/bin/bash") < 0) goto done;
  int shared = bpw_other_primary_gid (user, existing.gid);
  if (shared < 0) goto done;
  bpw_snapshot snap[3] = { { .path = paths[0] }, { .path = paths[1] }, { .path = paths[2] } };
  bpw_unwind_snapshot cleanup = { .snap = snap, .count = 3, .active = 1 };
  add_unwind_protect (bpw_snapshot_unwind, &cleanup);
  attempted = 1;
  if (bpw_snapshot_all (snap, 3) < 0) { cleanup.active = 0; goto done; }
  snap[0].touched = 1;
  if (bpw_file_delete_user (paths[0], user) < 0) goto rollback;
  snap[1].touched = 1;
  if (bpw_shadow_delete (user) < 0) goto rollback;
  snap[2].touched = 1;
  if (bpw_group_delete_user (user, existing.gid, shared) < 0) goto rollback;
  rc = EXECUTION_SUCCESS;
rollback:
  if (bpw_snapshot_finish (snap, 3, rc != EXECUTION_SUCCESS) < 0 && rc == EXECUTION_SUCCESS)
    { bpw_error ("account deletion committed but backup cleanup failed"); rc = EXECUTION_FAILURE; }
  cleanup.active = 0;
done:
  run_unwind_frame ("passwd mutation lock");
  if (attempted) bpw_republish ();   /* committed or rolled back */
  return rc;
}

static int
bpw_info_cmd (WORD_LIST *args)
{
  if (!args || args->next) { bpw_error ("info needs USER"); return EX_USAGE; }
  bpw_user u;
  if (!*args->word->word || bpw_lookup_user (args->word->word, &u, "/bin/sh") < 0)
    { bpw_error ("no passwd entry for %s", args->word->word); return EXECUTION_FAILURE; }
  const char *state = "NP";
  /* A status query must not use the authentication lookup: locked and
     empty passwords are successful results, not authentication errors. */
  FILE *f = fopen (bpw_shadow_path (), "r");
  if (f)
    {
      char *line = NULL; size_t cap = 0; ssize_t n;
      while ((n = getline (&line, &cap, f)) > 0)
        {
          if (n && line[n - 1] == '\n') line[n - 1] = '\0';
          char *colon = strchr (line, ':');
          if (!colon) continue;
          *colon = '\0';
          if (strcmp (line, args->word->word) == 0)
            {
              char *h = colon + 1;
              if (*h == '!' || *h == '*') state = "L";
              else if (*h && *h != ':') state = "P";
              break;
            }
        }
      free (line); fclose (f);
    }
  printf ("%s uid=%u gid=%u home=%s shell=%s password=%s\n",
          u.name, u.uid, u.gid, u.home, u.shell, state);
  return EXECUTION_SUCCESS;
}

static int
bpw_list_cmd (WORD_LIST *args)
{
  int long_out = 0;
  for (WORD_LIST *p = args; p; p = p->next)
    {
      if (strcmp (p->word->word, "-l") == 0) long_out = 1;
      else { bpw_error ("list: unexpected arg %s", p->word->word); return EX_USAGE; }
    }
  FILE *f = fopen (bpw_passwd_path (), "r");
  if (!f) { bpw_error ("open passwd: %s", strerror (errno)); return EXECUTION_FAILURE; }
  char *line = NULL; size_t cap = 0; ssize_t n;
  while ((n = getline (&line, &cap, f)) > 0)
    {
      if (n && line[n - 1] == '\n') line[n - 1] = '\0';
      char *fields[7];
      if (bpw_passwd_fields (line, fields) == 0 && *fields[0])
        {
          if (long_out)
            printf ("%s:%s:%s:%s:%s\n", fields[0], fields[2], fields[3],
                    fields[5], fields[6]);
          else
            printf ("%s\n", fields[0]);
        }
    }
  free (line);
  fclose (f);
  return EXECUTION_SUCCESS;
}

static int
bpw_expire_inner (WORD_LIST *args)
{
  if (!args) { bpw_error ("expire needs USER [DAYS]"); return EX_USAGE; }
  const char *user = args->word->word;
  const char *days = args->next ? args->next->word->word : "0";
  if (args->next && args->next->next) { bpw_error ("expire: too many args"); return EX_USAGE; }

  unsigned int day_value;
  if (bpw_parse_id (days, &day_value) < 0) return EXECUTION_FAILURE;
  const char *path = bpw_shadow_path ();
  FILE *in = fopen (path, "r");
  if (!in) { bpw_error ("open %s: %s", path, strerror (errno)); return EXECUTION_FAILURE; }
  struct stat st;
  if (fstat (fileno (in), &st) < 0) { fclose (in); return EXECUTION_FAILURE; }
  char tmp[512];
  int fd = bpw_temp_open (path, tmp, sizeof tmp, st.st_mode & 07777);
  if (fd < 0) { fclose (in); return EXECUTION_FAILURE; }
  FILE *out = fdopen (fd, "w");
  if (!out) { close (fd); unlink (tmp); fclose (in); return EXECUTION_FAILURE; }
  char *line = NULL; size_t cap = 0; ssize_t n; int found = 0;
  while ((n = getline (&line, &cap, in)) > 0)
    {
      if (n && line[n - 1] == '\n') line[n - 1] = '\0';
      char *copy = strdup (line);
      char *name = copy;
      char *c1 = copy ? strchr (copy, ':') : NULL;
      char *hash = c1 ? c1 + 1 : NULL;
      char *c2 = hash ? strchr (hash, ':') : NULL;
      if (c1)
        *c1 = '\0';
      if (name && strcmp (name, user) == 0)
        {
          found = 1;
          if (c2)
            {
              *c2 = '\0';
              char *aging = c2 + 1;
              char *after_lastchg = strchr (aging, ':');
              if (after_lastchg)
                fprintf (out, "%s:%s:%s:%s\n", name, hash ? hash : "", days,
                         after_lastchg + 1);
              else
                fprintf (out, "%s:%s:%s:0:99999:7:::\n", name,
                         hash ? hash : "", days);
            }
          else
            fprintf (out, "%s:%s:%s:0:99999:7:::\n", name, hash ? hash : "", days);
        }
      else
        fprintf (out, "%s\n", line);
      free (copy);
    }
  int bad = ferror (in) || ferror (out);
  free (line); if (fclose (in) != 0) bad = 1;
  if (fflush (out) != 0 || fsync (fd) != 0) bad = 1;
  if (fclose (out) != 0) bad = 1;
  if (bad || !found || rename (tmp, path) != 0)
    { unlink (tmp); return EXECUTION_FAILURE; }
  return bpw_fsync_parent (path) == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
}

static int
bpw_expire_cmd (WORD_LIST *args)
{
  unsigned int days;
  if (!args || (args->next && args->next->next) ||
      (args->next && bpw_parse_id (args->next->word->word, &days) < 0))
    return bpw_expire_inner (args);
  const char *paths[] = { bpw_shadow_path () };
  bpw_dir_locks locks = { 0 };
  int rc = EXECUTION_FAILURE;
  int attempted = 0;   /* the snapshot links the files: ctime changes */
  begin_unwind_frame ("passwd mutation lock");
  add_unwind_protect (bpw_unlock_dirs, &locks);
  if (bpw_lock_dirs (&locks, paths, 1) < 0)
    { bpw_error ("cannot lock account directory: %s", strerror (errno)); goto done; }
  bpw_user existing;
  if (bpw_lookup_user (args->word->word, &existing, "/bin/bash") < 0) goto done;
  bpw_snapshot snap[1] = { { .path = paths[0] } };
  bpw_unwind_snapshot cleanup = { .snap = snap, .count = 1, .active = 1 };
  add_unwind_protect (bpw_snapshot_unwind, &cleanup);
  attempted = 1;
  if (bpw_snapshot_all (snap, 1) < 0) { cleanup.active = 0; goto done; }
  snap[0].touched = 1;
  rc = bpw_expire_inner (args);
  if (bpw_snapshot_finish (snap, 1, rc != EXECUTION_SUCCESS) < 0 && rc == EXECUTION_SUCCESS)
    { bpw_error ("expiry update committed but backup cleanup failed"); rc = EXECUTION_FAILURE; }
  cleanup.active = 0;
done:
  run_unwind_frame ("passwd mutation lock");
  if (attempted) bpw_republish ();   /* committed or rolled back */
  return rc;
}

static int
bpw_set_hash (const char *user, const char *phc, const bpw_auth_snapshot *auth)
{
  int rc = bpw_shadow_set_transaction_checked (user, phc, 1, auth);
  if (rc == BPW_AUTH_CHANGED) bpw_error ("authentication changed; retry password change");
  return rc ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

static int
bpw_set_user (const char *user, const bpw_auth_snapshot *auth)
{
  bpw_secret_ref secret = { -1, 0, 0 };
  size_t secret_len = 0;
  int sr = bpw_read_new_password_secret (&secret, &secret_len);
  if (sr == 0)
    {
      char phc[512];
      int rc = bpw_hash_secret_ref (&secret, phc, sizeof phc);
      bpw_secret_clear (&secret);
      if (rc < 0) return EXECUTION_FAILURE;
      return bpw_set_hash (user, phc, auth);
    }
  if (sr != -2)
    return EXECUTION_FAILURE;
  unsigned char *pw = NULL; size_t pw_len = 0;
  if (bpw_read_new_password (&pw, &pw_len) < 0) return EXECUTION_FAILURE;
  char phc[512];
  int rc = bpw_hash_secret (pw, pw_len, phc, sizeof phc);
  bpw_release_tty_password (pw);
  if (rc < 0) return EXECUTION_FAILURE;
  return bpw_set_hash (user, phc, auth);
}

static int
bpw_set_cmd (WORD_LIST *args)
{
  if (!args || args->next) { bpw_error ("set needs USER"); return EX_USAGE; }
  return bpw_set_user (args->word->word, NULL);
}

static int
bpw_set_fd_cmd (WORD_LIST *args)
{
  if (!args || !args->next) { bpw_error ("set-fd needs USER FD"); return EX_USAGE; }
  bpw_user user;
  if (!bpw_valid_user (args->word->word) ||
      bpw_lookup_user (args->word->word, &user, "/bin/bash") < 0)
    { bpw_error ("invalid or missing user"); return EXECUTION_FAILURE; }
  int fd = atoi (args->next->word->word);
  bpw_secret_ref secret = { -1, 0, 0 };
  size_t secret_len = 0;
  int sr = bpw_read_fd_secret (fd, &secret, &secret_len);
  if (sr == 0)
    {
      if (secret_len == 0)
        { bpw_secret_clear (&secret); bpw_error ("empty password rejected"); return EXECUTION_FAILURE; }
      char phc[512];
      int rc = bpw_hash_secret_ref (&secret, phc, sizeof phc);
      bpw_secret_clear (&secret);
      if (rc < 0) return EXECUTION_FAILURE;
      return bpw_shadow_set_transaction (args->word->word, phc, 1) == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
    }
  if (sr != -2)
    return EXECUTION_FAILURE;
  unsigned char *pw = NULL; size_t pw_len = 0;
  if (bpw_read_fd_all (fd, &pw, &pw_len) < 0) return EXECUTION_FAILURE;
  if (pw_len == 0) { free (pw); bpw_error ("empty password rejected"); return EXECUTION_FAILURE; }
  char phc[512];
  int rc = bpw_hash_secret (pw, pw_len, phc, sizeof phc);
  bpw_wipe (pw, pw_len); free (pw);
  if (rc < 0) return EXECUTION_FAILURE;
  return bpw_shadow_set_transaction (args->word->word, phc, 1) == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
}

typedef struct {
  bpw_auth_snapshot auth;
  bpw_secret_ref secret;
  unsigned char *old;
} bpw_change_state;

static void
bpw_change_cleanup (void *arg)
{
  bpw_change_state *state = arg;
  bpw_secret_clear (&state->secret);
  bpw_release_tty_password (state->old);
  state->old = NULL;
  if (state->auth.fd >= 0) close (state->auth.fd);
  state->auth.fd = -1;
  bpw_wipe (state->auth.phc, sizeof state->auth.phc);
}

static int
bpw_change_cmd (WORD_LIST *args)
{
  const char *user = args ? args->word->word : bpw_current_environment->user;
  if (!user || !*user) user = "root";
  if (args && args->next) { bpw_error ("change takes at most USER"); return EX_USAGE; }
  bpw_change_state state = { .auth = { .fd = -1 }, .secret = { -1, 0, 0 }, .old = NULL };
  size_t old_len = 0;
  int rc = EXECUTION_FAILURE;
  begin_unwind_frame ("passwd change authentication");
  add_unwind_protect (bpw_change_cleanup, &state);
  int sr = bpw_read_tty_secret ("Current password: ", &state.secret, &old_len);
  if (sr == 0)
    {
      if (bpw_secret_export_once (&state.secret, &state.old, &old_len) < 0) goto done;
      bpw_secret_clear (&state.secret);
    }
  else if (sr == -2)
    {
      if (bpw_read_tty_password ("Current password: ", &state.old, &old_len) < 0) goto done;
    }
  else goto done;
  if (bpw_check_lockout (user) < 0 ||
      bpw_shadow_phc_capture (user, state.auth.phc, sizeof state.auth.phc, &state.auth) != 0)
    goto auth_failure;
  int verified = bpw_verify_secret (state.old, old_len, state.auth.phc);
  bpw_release_tty_password (state.old);
  state.old = NULL;
  if (verified != 0)
    {
      if (verified == 1) bpw_record_failure (user);
      goto auth_failure;
    }
  bpw_record_success (user);
  rc = bpw_set_user (user, &state.auth);
  goto done;
auth_failure:
  bpw_error ("authentication failure");
done:
  run_unwind_frame ("passwd change authentication");
  return rc;
}

/* One line of standard input that is not a terminal, with the prompt on
   standard error: `printf 'PW\nPW\n' | passwd USER'.  -2: end of input. */
static int
bpw_read_stdin_password (const char *prompt, unsigned char **out, size_t *out_len)
{
  fputs (prompt, stderr);
  fflush (stderr);
  unsigned char *buf = bpw_private_map (BPW_MAX_PASSWORD);
  if (!buf) return -1;
  size_t len = 0;
  int rc = 0;
  for (;;)
    {
      unsigned char c;
      ssize_t r = read (STDIN_FILENO, &c, 1);
      if (r < 0 && errno == EINTR) { bpw_check_signals (); continue; }
      if (r == 0 && !len) { rc = -2; break; }
      if (r < 0) { rc = -1; break; }
      if (r == 0 || c == '\n') break;
      if (len >= BPW_MAX_PASSWORD) { errno = E2BIG; rc = -1; break; }
      buf[len++] = c;
    }
  if (rc) { bpw_release_tty_password (buf); return rc; }
  *out = buf;
  *out_len = len;
  return 0;
}

static int
bpw_read_login_password (const char *prompt, unsigned char **out, size_t *out_len)
{
  if (!isatty (STDIN_FILENO)) return bpw_read_stdin_password (prompt, out, out_len);
  return bpw_read_tty_password (prompt, out, out_len);
}

/* Changing one's own password (r134-a5-052).

   An ordinary user cannot read or replace /etc/shadow.  passwd therefore
   keeps its dialog in the user's process and asks `passwd serve', a root
   service on a Unix socket, to check and change the password.  Both sides
   are in this file, and bpw_own_change below is the only code that decides.

   Trust boundary:
   - The account is the single /etc/passwd entry with the uid that
     SO_PEERCRED reports.  A request holds no name and no uid.
   - A request is one bpw_request of fixed size and the answer is one
     bpw_reply.  The answer holds a code, never text.
   - The listener reads no client data.  It admits a connection by uid and
     forks; the child reads one request, answers and exits.
   - One connection per uid is served at a time.  This keeps the failure
     count exact and a user from taking the places of others.  */
#define BPW_SOCKET "/run/bash-os/passwd/socket"
#define BPW_REQUEST_MAGIC 0x31575042u   /* "BPW1" */
#define BPW_SERVE_MAX 8                 /* connections served at a time */
#define BPW_SERVE_READ_SECONDS 10       /* to send a complete request */
#define BPW_REPLY_SECONDS 60
#define BPW_BUSY_TRIES 50               /* a tenth of a second apart */
#define BPW_OVERFLOW_UID 65534          /* a uid this namespace cannot name */
/* Debian's limits for a new password. */
#define BPW_NEW_MIN 6
#define BPW_NEW_MAX 511

enum { BPW_ASK_CHECK = 1, BPW_ASK_CHANGE = 2 };

typedef struct {
  uint32_t magic, ask, current_len, new_len;
  unsigned char current[BPW_MAX_PASSWORD];
  unsigned char new[BPW_NEW_MAX + 1];
} bpw_request;

typedef struct {
  uint32_t code, seconds;
} bpw_reply;

enum {
  BPW_OWN_OK, BPW_OWN_DENIED, BPW_OWN_LOCKED, BPW_OWN_EARLY, BPW_OWN_SAME,
  BPW_OWN_SHORT, BPW_OWN_LONG, BPW_OWN_FAILED, BPW_OWN_BUSY,
  BPW_OWN_NO_ANSWER   /* client only: the connection ended without a reply */
};

/* May USER change the password today?  The rules and their order are those
   of Debian's pam_unix.  FD is the shadow file the hash was read from. */
static int
bpw_own_aging (int fd, const char *user)
{
  int copy = fcntl (fd, F_DUPFD_CLOEXEC, 3);
  FILE *f = copy < 0 ? NULL : fdopen (copy, "r");
  if (!f) { if (copy >= 0) close (copy); return BPW_OWN_FAILED; }
  rewind (f);
  enum { LAST, MIN, MAX, WARN, INACTIVE, EXPIRE, DAYS };
  long long day[DAYS], today = time (NULL) / 86400;
  char *line = NULL;
  size_t cap = 0;
  int rows = 0, bad = 0;
  while (getline (&line, &cap, f) >= 0)
    {
      char *rest = line;
      line[strcspn (line, "\n")] = '\0';
      if (strcmp (strsep (&rest, ":"), user)) continue;
      rows++;
      strsep (&rest, ":");   /* the hash */
      for (int i = 0; i < DAYS; i++)
        {
          char *text = strsep (&rest, ":");
          unsigned int value;
          day[i] = -1;       /* an empty or missing field sets no limit */
          if (!text || !*text || !strcmp (text, "-1")) continue;
          if (bpw_parse_id (text, &value) < 0) bad = 1;
          else day[i] = value;
        }
    }
  if (ferror (f)) bad = 1;
  if (line) bpw_wipe (line, cap);
  free (line);
  fclose (f);
  if (rows != 1 || bad) return BPW_OWN_DENIED;
  if (day[EXPIRE] >= 0 && today >= day[EXPIRE]) return BPW_OWN_DENIED;
  if (day[LAST] <= 0 || day[LAST] > today) return BPW_OWN_OK;
  long long age = today - day[LAST];
  if (day[MAX] >= 0 && day[INACTIVE] >= 0 && age >= day[MAX] + day[INACTIVE])
    return BPW_OWN_DENIED;
  if (day[MAX] >= 0 && age >= day[MAX]) return BPW_OWN_OK;   /* it must be changed */
  return age < day[MIN] ? BPW_OWN_EARLY : BPW_OWN_OK;
}

/* Verify USER's current password and, unless NEW is null, replace it.
   Returns a BPW_OWN_ code; *SECONDS is the time left of a lockout. */
static int
bpw_own_change (const char *user, const unsigned char *current, size_t current_len,
                const unsigned char *new, size_t new_len, unsigned int *seconds)
{
  char path[256], verified[512] = "", phc[512] = "";
  int count, code = BPW_OWN_DENIED;
  long last, locked_until, now = (long) time (NULL);
  if (bpw_lock_path (user, path, sizeof path) < 0) return BPW_OWN_FAILED;
  bpw_read_lock_state (path, &count, &last, &locked_until);
  if (locked_until > now)
    {
      *seconds = (unsigned int) (locked_until - now);
      return BPW_OWN_LOCKED;
    }
  bpw_change_state state = { .auth = { .fd = -1 }, .secret = { -1, 0, 0 }, .old = NULL };
  begin_unwind_frame ("passwd own change");
  add_unwind_protect (bpw_change_cleanup, &state);
  /* Another account's change replaces the shadow file too.  Read it again
     then, so that a busy user cannot make other users' changes fail. */
  for (int tries = 0; tries < 10; tries++)
    {
      bpw_quiet = 1;   /* a user could fill the service's log with these */
      int r = bpw_shadow_phc_capture (user, state.auth.phc, sizeof state.auth.phc, &state.auth);
      if (!r && strcmp (verified, state.auth.phc))
        {
          r = bpw_verify_secret (current, current_len, state.auth.phc);
          if (r == 1)
            {
              bpw_record_failure (user);
              sleep (1);   /* slow guesses also if the count cannot be kept */
            }
          if (!r)
            {
              bpw_record_success (user);
              strcpy (verified, state.auth.phc);
            }
        }
      bpw_quiet = 0;
      code = r ? BPW_OWN_DENIED : bpw_own_aging (state.auth.fd, user);
      if (code || !new) break;
      if (new_len == current_len && !memcmp (new, current, new_len)) code = BPW_OWN_SAME;
      else if (new_len < BPW_NEW_MIN) code = BPW_OWN_SHORT;
      else if (new_len > BPW_NEW_MAX) code = BPW_OWN_LONG;
      else if (!*phc && bpw_hash_secret (new, new_len, phc, sizeof phc) < 0) code = BPW_OWN_FAILED;
      if (code) break;
      r = bpw_shadow_set_transaction_checked (user, phc, 0, &state.auth);
      code = r ? BPW_OWN_FAILED : BPW_OWN_OK;
      if (r != BPW_AUTH_CHANGED) break;
      bpw_change_cleanup (&state);
    }
  run_unwind_frame ("passwd own change");
  bpw_wipe (verified, sizeof verified);
  bpw_wipe (phc, sizeof phc);
  return code;
}

/* Find the one account with this uid: -1 if there is none or several share
   it, or if its name is not the first entry of that name. */
static int
bpw_unique_uid (uid_t uid, bpw_user *out)
{
  FILE *f = fopen (bpw_passwd_path (), "r");
  if (!f) return -1;
  char *line = NULL, name[sizeof out->name] = "";
  size_t cap = 0;
  int found = 0;
  while (getline (&line, &cap, f) >= 0)
    {
      char *field[7];
      unsigned int id;
      line[strcspn (line, "\n")] = '\0';
      if (bpw_passwd_fields (line, field) < 0 || bpw_parse_id (field[2], &id) < 0 || id != uid)
        continue;
      found++;
      if (bpw_valid_user (field[0]) && strlen (field[0]) < sizeof name) strcpy (name, field[0]);
    }
  if (ferror (f)) found = 0;
  free (line);
  fclose (f);
  return found == 1 && *name && !bpw_lookup_user (name, out, "/bin/sh") && out->uid == uid ? 0 : -1;
}

/* SO_PEERCRED gives the effective uid at connect time, in this process's
   terms.  Refuse besides a process that runs under more than one uid or in
   another user namespace.  This can only refuse: it never names an account. */
static int
bpw_peer_is_plain (const struct ucred *peer)
{
  char path[64], ours[64], theirs[64];
  if (peer->pid <= 0) return 0;   /* not visible here */
  ssize_t n = readlink ("/proc/self/ns/user", ours, sizeof ours);
  if (n > 0)                      /* else a kernel without user namespaces */
    {
      snprintf (path, sizeof path, "/proc/%ld/ns/user", (long) peer->pid);
      if (readlink (path, theirs, sizeof theirs) != n || memcmp (ours, theirs, (size_t) n)) return 0;
    }
  snprintf (path, sizeof path, "/proc/%ld/status", (long) peer->pid);
  FILE *f = fopen (path, "r");
  if (!f) return 0;
  char line[256];
  unsigned int id[4];
  int plain = 0;
  while (fgets (line, sizeof line, f))
    if (sscanf (line, "Uid: %u %u %u %u", &id[0], &id[1], &id[2], &id[3]) == 4)
      {
        plain = id[0] == peer->uid && id[1] == peer->uid && id[2] == peer->uid && id[3] == peer->uid;
        break;
      }
  fclose (f);
  return plain;
}

static int
bpw_peer (int fd, struct ucred *peer)
{
  socklen_t len = sizeof *peer;
  return getsockopt (fd, SOL_SOCKET, SO_PEERCRED, peer, &len) || len != sizeof *peer ? -1 : 0;
}

static int
bpw_receive (int fd, void *data, size_t size)
{
  unsigned char *p = data;
  while (size)
    {
      ssize_t n = recv (fd, p, size, 0);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) return -1;
      p += n;
      size -= (size_t) n;
    }
  return 0;
}

static void
bpw_answer (int fd, int code, unsigned int seconds)
{
  bpw_reply reply = { .code = (uint32_t) code, .seconds = seconds };
  (void) send (fd, &reply, sizeof reply, MSG_NOSIGNAL | MSG_DONTWAIT);
}

static void
bpw_request_free (bpw_request *q)
{
  if (!q) return;
  bpw_wipe (q, sizeof *q);
  munlock (q, sizeof *q);
  munmap (q, sizeof *q);
}

/* Every byte that the lengths do not cover must be zero. */
static int
bpw_request_ok (const bpw_request *q)
{
  if (q->magic != BPW_REQUEST_MAGIC || (q->ask != BPW_ASK_CHECK && q->ask != BPW_ASK_CHANGE)
      || q->current_len > sizeof q->current || q->new_len > sizeof q->new
      || (q->ask == BPW_ASK_CHANGE) != (q->new_len != 0))
    return 0;
  for (size_t i = q->current_len; i < sizeof q->current; i++) if (q->current[i]) return 0;
  for (size_t i = q->new_len; i < sizeof q->new; i++) if (q->new[i]) return 0;
  return 1;
}

/* The child of one connection.  U is the account of the peer's uid. */
static void __attribute__ ((noreturn))
bpw_serve_one (int fd, const struct ucred *peer, const bpw_user *u)
{
  const struct rlimit none = { 0, 0 };
  (void) setrlimit (RLIMIT_CORE, &none);
  (void) prctl (PR_SET_DUMPABLE, 0);
  unsigned int seconds = 0;
  int code = BPW_OWN_DENIED, change = 0;
  bpw_request *q = NULL;
  /* SIGALRM, the only signal not blocked here, ends a client that does not
     send its request in time.  Nothing has been changed before that. */
  alarm (BPW_SERVE_READ_SECONDS);
  if (bpw_peer_is_plain (peer))
    {
      q = bpw_private_map (sizeof *q);
      if (!q || bpw_receive (fd, q, sizeof *q) < 0) { bpw_request_free (q); _exit (1); }
      alarm (0);
      if (bpw_request_ok (q))
        {
          change = q->ask == BPW_ASK_CHANGE;
          code = bpw_own_change (u->name, q->current, q->current_len,
                                 change ? q->new : NULL, q->new_len, &seconds);
        }
      bpw_request_free (q);
    }
  bpw_answer (fd, code, seconds);
  if (change && code == BPW_OWN_OK)
    {
      openlog ("passwd", LOG_PID, LOG_AUTHPRIV);
      syslog (LOG_NOTICE, "password changed for %s", u->name);
    }
  _exit (0);
}

static volatile sig_atomic_t bpw_serve_stop;

static void
bpw_serve_signal (int sig)
{
  if (sig != SIGCHLD) bpw_serve_stop = 1;
}

/* Open the listening socket.  Its directory must belong to root alone and
   is locked while the service runs, so a second one cannot take its place. */
static int
bpw_serve_open (const char *path, int *lock)
{
  struct sockaddr_un at = { .sun_family = AF_UNIX };
  char dir[sizeof at.sun_path];
  struct stat st;
  if (strlen (path) >= sizeof at.sun_path || bpw_parent_dir (path, dir, sizeof dir) < 0)
    { bpw_error ("serve: %s: unusable socket path", path); return -1; }
  strcpy (at.sun_path, path);
  if (mkdir (dir, 0755) < 0 && errno != EEXIST)
    { bpw_error ("serve: %s: %s", dir, strerror (errno)); return -1; }
  *lock = open (dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (*lock < 0 || fstat (*lock, &st) < 0)
    { bpw_error ("serve: %s: %s", dir, strerror (errno)); return -1; }
  if (st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)))
    { bpw_error ("serve: %s must belong to root and not be writable by others", dir); return -1; }
  if (fchmod (*lock, 0755) < 0 || flock (*lock, LOCK_EX | LOCK_NB) < 0)
    {
      bpw_error ("serve: %s: %s", dir, errno == EWOULDBLOCK ? "the service is already running" : strerror (errno));
      return -1;
    }
  int fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0) { bpw_error ("serve: socket: %s", strerror (errno)); return -1; }
  if (lstat (path, &st) == 0 && S_ISSOCK (st.st_mode)) (void) unlink (path);
  if (bind (fd, (struct sockaddr *) &at, sizeof at) < 0 || chmod (path, 0666) < 0
      || listen (fd, 32) < 0)
    {
      bpw_error ("serve: %s: %s", path, strerror (errno));
      close (fd);
      return -1;
    }
  return fd;
}

typedef struct { pid_t pid; uid_t uid; } bpw_served;

/* Accept one connection and fork its child, or answer why not.  Nothing is
   read from the client here. */
static void
bpw_serve_accept (int listener, int lock, bpw_served *served)
{
  struct ucred peer;
  bpw_user u;
  int slot = -1, busy = 0;
  int fd = accept4 (listener, NULL, NULL, SOCK_CLOEXEC);
  if (fd < 0)
    {
      struct timespec pause = { .tv_nsec = 50000000 };
      /* Out of descriptors or memory: the connection is still waiting. */
      if (errno != EAGAIN && errno != EINTR && errno != ECONNABORTED) nanosleep (&pause, NULL);
      return;
    }
  if (bpw_peer (fd, &peer) < 0 || peer.uid == 0 || peer.uid == BPW_OVERFLOW_UID
      || bpw_unique_uid (peer.uid, &u) < 0)
    { bpw_answer (fd, BPW_OWN_DENIED, 0); close (fd); return; }
  for (int i = 0; i < BPW_SERVE_MAX; i++)
    if (!served[i].pid) slot = i;
    else if (served[i].uid == peer.uid) busy = 1;
  pid_t pid = busy || slot < 0 ? -1 : fork ();
  if (pid == 0)
    {
      sigset_t blocked;
      close (listener);
      close (lock);
      signal (SIGALRM, SIG_DFL);
      sigfillset (&blocked);
      sigdelset (&blocked, SIGALRM);
      sigprocmask (SIG_SETMASK, &blocked, NULL);
      bpw_serve_one (fd, &peer, &u);
    }
  if (pid < 0) bpw_answer (fd, BPW_OWN_BUSY, 0);
  else { served[slot].pid = pid; served[slot].uid = peer.uid; }
  close (fd);
}

static int
bpw_serve_reap (bpw_served *served)
{
  int left = 0;
  for (int i = 0; i < BPW_SERVE_MAX; i++)
    if (served[i].pid && waitpid (served[i].pid, NULL, WNOHANG) != 0) served[i].pid = 0;
    else if (served[i].pid) left++;
  return left;
}

/* passwd serve: run the service in the foreground until a signal ends it. */
static int
bpw_serve_cmd (WORD_LIST *args)
{
  if (args) { bpw_error ("serve takes no arguments"); return EX_USAGE; }
  if (getuid () || geteuid ()) { bpw_error ("Permission denied."); return EXECUTION_FAILURE; }
  const char *path = bpw_current_environment->socket_path;
  int lock = -1, listener = bpw_serve_open (path, &lock);
  if (listener < 0) { if (lock >= 0) close (lock); return EXECUTION_FAILURE; }

  /* These signals are delivered only inside ppoll, and to the handler here:
     Bash's own would collect the children and forget them. */
  static const int caught[] = { SIGCHLD, SIGTERM, SIGINT, SIGHUP, SIGQUIT };
  enum { CAUGHT = sizeof caught / sizeof *caught };
  struct sigaction action = { .sa_handler = bpw_serve_signal }, old[CAUGHT];
  sigset_t block, before, waiting;
  sigemptyset (&action.sa_mask);
  sigemptyset (&block);
  for (int i = 0; i < CAUGHT; i++) sigaddset (&block, caught[i]);
  sigprocmask (SIG_BLOCK, &block, &before);
  waiting = before;
  for (int i = 0; i < CAUGHT; i++)
    {
      sigdelset (&waiting, caught[i]);
      sigaction (caught[i], &action, &old[i]);
    }
  bpw_serve_stop = 0;

  bpw_served served[BPW_SERVE_MAX] = { { 0 } };
  struct pollfd ready = { .fd = listener, .events = POLLIN };
  while (!bpw_serve_stop)
    {
      int n = ppoll (&ready, 1, NULL, &waiting);
      (void) bpw_serve_reap (served);
      if (n > 0 && !bpw_serve_stop) bpw_serve_accept (listener, lock, served);
    }
  (void) unlink (path);
  close (listener);
  /* Let a change that has begun finish; the supervisor allows two seconds. */
  for (int i = 0; i < 180 && bpw_serve_reap (served); i++)
    {
      struct timespec pause = { .tv_nsec = 10000000 };
      nanosleep (&pause, NULL);
    }
  close (lock);
  for (int i = 0; i < CAUGHT; i++) sigaction (caught[i], &old[i], NULL);
  sigprocmask (SIG_SETMASK, &before, NULL);
  return EXECUTION_SUCCESS;
}

/* Connect to the service and make sure that root is listening. */
static int
bpw_service_connect (void)
{
  const char *path = bpw_current_environment->socket_path;
  struct sockaddr_un at = { .sun_family = AF_UNIX };
  const struct timeval limit = { .tv_sec = BPW_REPLY_SECONDS };
  struct ucred peer;
  if (strlen (path) >= sizeof at.sun_path) { errno = ENAMETOOLONG; return -1; }
  strcpy (at.sun_path, path);
  int fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0), r;
  if (fd < 0) return -1;
  (void) setsockopt (fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit);
  (void) setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
  do r = connect (fd, (struct sockaddr *) &at, sizeof at);
  while (r < 0 && errno == EINTR);
  if (!r && !(r = bpw_peer (fd, &peer)) && peer.uid != 0) { errno = EPERM; r = -1; }
  if (r < 0) { int saved = errno; close (fd); errno = saved; return -1; }
  return fd;
}

/* Send one request and wait for its answer.  There is no QUIT here, so an
   interrupt cannot leave the passwords behind or hide the outcome. */
static int
bpw_service_ask (const unsigned char *current, size_t current_len,
                 const unsigned char *new, size_t new_len, unsigned int *seconds)
{
  if (new && new_len > BPW_NEW_MAX) return BPW_OWN_LONG;   /* does not fit */
  bpw_request *q = bpw_private_map (sizeof *q);
  if (!q) return BPW_OWN_FAILED;
  q->magic = BPW_REQUEST_MAGIC;
  q->ask = new ? BPW_ASK_CHANGE : BPW_ASK_CHECK;
  q->current_len = (uint32_t) current_len;
  memcpy (q->current, current, current_len);
  if (new)
    {
      q->new_len = (uint32_t) new_len;
      memcpy (q->new, new, new_len);
    }
  bpw_reply reply = { .code = BPW_OWN_BUSY };
  for (int tries = 0; tries < BPW_BUSY_TRIES && reply.code == BPW_OWN_BUSY; tries++)
    {
      struct timespec pause = { .tv_nsec = 100000000 };
      if (tries) nanosleep (&pause, NULL);
      int fd = bpw_service_connect ();
      if (fd < 0) { reply.code = BPW_OWN_FAILED; break; }
      const unsigned char *p = (const unsigned char *) q;
      for (size_t left = sizeof *q; left;)
        {
          ssize_t n = send (fd, p, left, MSG_NOSIGNAL);
          if (n < 0 && errno == EINTR) continue;
          if (n <= 0) break;   /* refused early: the answer says why */
          p += n;
          left -= (size_t) n;
        }
      if (bpw_receive (fd, &reply, sizeof reply) < 0 || reply.code > BPW_OWN_BUSY)
        reply.code = BPW_OWN_NO_ANSWER;
      close (fd);
    }
  bpw_request_free (q);
  *seconds = reply.seconds;
  return (int) reply.code;
}

/* What the user is told about a code; nothing for BPW_OWN_DENIED, as on
   Debian.  Returns 1 if another new password may be tried. */
static int
bpw_own_message (int code, unsigned int seconds)
{
  switch (code)
    {
    case BPW_OWN_LOCKED: bpw_error ("account locked; try again in %u seconds", seconds); break;
    case BPW_OWN_EARLY: fputs ("You must wait longer to change your password.\n", stderr); break;
    case BPW_OWN_BUSY: bpw_error ("the password service is busy; try again later"); break;
    case BPW_OWN_FAILED: bpw_error ("the password could not be changed"); break;
    case BPW_OWN_SAME: fputs ("The password has not been changed.\n", stderr); return 1;
    case BPW_OWN_SHORT: fputs ("You must choose a longer password.\n", stderr); return 1;
    case BPW_OWN_LONG: fputs ("You must choose a shorter password.\n", stderr); return 1;
    }
  return 0;
}

/* passwd [LOGIN] as Debian's: an ordinary user proves the current password
   first, root does not; then the new one twice.  Exit 10 when the password
   stays as it was, 1 for an account the caller may not change. */
static int
bpw_login_cmd (const char *name, int quiet)
{
  struct passwd *caller = name ? NULL : getpwuid (getuid ());
  char own[sizeof ((bpw_user *) 0)->name];
  if (!name)
    {
      if (!caller) { bpw_error ("Cannot determine your user name."); return EXECUTION_FAILURE; }
      snprintf (own, sizeof own, "%s", caller->pw_name);
      name = own;
    }
  bpw_user u;
  if (bpw_require_user (name, &u, 1) < 0) return EXECUTION_FAILURE;
  int ordinary = getuid () != 0;
  if (ordinary && getuid () != u.uid)
    {
      bpw_error ("You may not view or modify password information for %s.", u.name);
      return EXECUTION_FAILURE;
    }
  int service = ordinary && geteuid () && access (bpw_shadow_path (), R_OK | W_OK) < 0;
  if (service)
    {
      /* Never ask for a password that cannot be checked. */
      int fd = bpw_service_connect ();
      if (fd < 0)
        {
          bpw_error ("cannot reach the password service: %s", strerror (errno));
          bpw_error ("password unchanged");
          return 10;
        }
      close (fd);
    }
  bpw_change_state state = { .auth = { .fd = -1 }, .secret = { -1, 0, 0 }, .old = NULL };
  unsigned char *pw = NULL;
  size_t len = 0, old_len = 0;
  unsigned int seconds = 0;
  int r, code, changed = 0, unknown = 0;
  begin_unwind_frame ("passwd login change");
  add_unwind_protect (bpw_change_cleanup, &state);
  add_unwind_protect (bpw_unwind_password, &pw);
  if (ordinary)
    {
      if (!quiet) { printf ("Changing password for %s.\n", u.name); fflush (stdout); }
      if (bpw_read_login_password ("Current password: ", &state.old, &old_len) < 0) goto done;
      code = service ? bpw_service_ask (state.old, old_len, NULL, 0, &seconds)
                     : bpw_own_change (u.name, state.old, old_len, NULL, 0, &seconds);
      bpw_check_signals ();
      if (code == BPW_OWN_NO_ANSWER) code = BPW_OWN_FAILED;
      if (code) { bpw_own_message (code, seconds); goto done; }
    }
  for (int tries = 0; tries < 3 && !changed; tries++)
    {
      unsigned char *again = NULL;
      size_t again_len = 0;
      bpw_unwind_password (&pw);
      r = bpw_read_login_password ("New password: ", &pw, &len);
      if (!r)
        {
          r = bpw_read_login_password ("Retype new password: ", &again, &again_len);
          int same = !r && len == again_len && !memcmp (pw, again, len);
          bpw_release_tty_password (again);
          if (!r && !same)
            { fputs ("Sorry, passwords do not match.\n", stderr); break; }
        }
      if (r)
        { fputs ("Password change has been aborted.\n", stderr); break; }
      if (!len)
        { fputs ("No password has been supplied.\n", stderr); continue; }
      if (ordinary)
        code = service ? bpw_service_ask (state.old, old_len, pw, len, &seconds)
                       : bpw_own_change (u.name, state.old, old_len, pw, len, &seconds);
      else if (len > BPW_NEW_MAX) code = BPW_OWN_LONG;
      else
        {
          char phc[512];
          code = bpw_hash_secret (pw, len, phc, sizeof phc) < 0
                 || bpw_shadow_set_transaction (u.name, phc, 1) ? BPW_OWN_DENIED : BPW_OWN_OK;
        }
      changed = code == BPW_OWN_OK;
      unknown = code == BPW_OWN_NO_ANSWER;
      if (!changed && !bpw_own_message (code, seconds)) break;
    }
done:
  run_unwind_frame ("passwd login change");
  if (changed)
    {
      fputs ("passwd: password updated successfully\n", stderr);
      return EXECUTION_SUCCESS;
    }
  if (unknown)
    {
      bpw_error ("the password service did not answer; check which password is valid");
      return 10;
    }
  bpw_error ("Authentication token manipulation error");
  bpw_error ("password unchanged");
  return 10;
}

/* Scan the private account databases rather than NSS when assigning IDs. */
static int
bpw_id_in_file (const char *path, unsigned int id, int is_group)
{
  FILE *f = fopen (path, "r");
  if (!f) return errno == ENOENT ? 0 : -1;
  char *line = NULL; size_t cap = 0; int found = 0;
  while (getline (&line, &cap, f) >= 0)
    {
      char *a = strchr (line, ':');
      char *b = a ? strchr (a + 1, ':') : NULL;
      char *c = b ? strchr (b + 1, ':') : NULL;
      if (c) { unsigned int v; *c = 0; if (bpw_parse_id (b + 1, &v) == 0 && v == id) { found = 1; break; } }
    }
  if (ferror (f)) found = -1;
  free (line); fclose (f); (void) is_group;
  return found;
}

static int
bpw_init_add (bpw_user *u, const char *name, WORD_LIST *opts, int *create_group)
{
  int have_uid = 0, have_gid = 0;
  if (!bpw_valid_user (name)) return -1;
  memset (u, 0, sizeof *u);
  snprintf (u->name, sizeof u->name, "%s", name);
  snprintf (u->gecos, sizeof u->gecos, "%s", name);
  snprintf (u->home, sizeof u->home, "/home/%s", name);
  snprintf (u->shell, sizeof u->shell, "/bin/bash");
  for (WORD_LIST *p = opts; p; p = p->next)
    {
      const char *w = p->word->word;
      if (!p->next) return -1;
      p = p->next; const char *v = p->word->word;
      if (!strcmp (w, "-u")) { if (bpw_parse_id (v, &u->uid) < 0) return -1; have_uid = 1; }
      else if (!strcmp (w, "-g")) { if (bpw_parse_id (v, &u->gid) < 0) return -1; have_gid = 1; }
      else if (!strcmp (w, "-d") || !strcmp (w, "-s"))
        {
          char *dst = !strcmp (w, "-d") ? u->home : u->shell;
          size_t sz = !strcmp (w, "-d") ? sizeof u->home : sizeof u->shell;
          if (strpbrk (v, ":\n\r") || strlen (v) >= sz) return -1;
          memcpy (dst, v, strlen (v) + 1);
        }
      else return -1;
    }
  if (!have_uid)
    {
      for (u->uid = 1000; u->uid < 60000; u->uid++)
        {
          int used = bpw_id_in_file (bpw_passwd_path (), u->uid, 0);
          int group_used = have_gid ? 0 : bpw_id_in_file (bpw_group_path (), u->uid, 1);
          if (used < 0 || group_used < 0) return -1;
          if (!used && !group_used) break;
        }
      if (u->uid == 60000) return -1;
    }
  if (have_uid)
    {
      int used = bpw_id_in_file (bpw_passwd_path (), u->uid, 0);
      if (used != 0) return -1;
    }
  if (!have_gid) u->gid = u->uid;
  int exists = bpw_id_in_file (bpw_group_path (), u->gid, 1);
  if (exists < 0) return -1;
  if (have_gid && !exists)
    { bpw_error ("add: primary group does not exist"); return -1; }
  *create_group = !exists;
  return 0;
}

static int
bpw_add_cmd (WORD_LIST *args)
{
  if (!args) { bpw_error ("add needs USER"); return EX_USAGE; }
  bpw_user u; int create_group;
  if (bpw_init_add (&u, args->word->word, args->next, &create_group) < 0)
    { bpw_error ("add: invalid account options"); return EX_USAGE; }

  bpw_secret_ref secret = { -1, 0, 0 };
  size_t secret_len = 0;
  int sr = bpw_read_new_password_secret (&secret, &secret_len);
  if (sr == 0)
    {
      char phc[512];
      int rc = bpw_hash_secret_ref (&secret, phc, sizeof phc);
      bpw_secret_clear (&secret);
      if (rc < 0) return EXECUTION_FAILURE;
      return bpw_create_account (&u, phc, create_group) == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
    }
  if (sr != -2)
    return EXECUTION_FAILURE;
  unsigned char *pw = NULL; size_t pw_len = 0;
  if (bpw_read_new_password (&pw, &pw_len) < 0) return EXECUTION_FAILURE;
  char phc[512];
  int rc = bpw_hash_secret (pw, pw_len, phc, sizeof phc);
  bpw_release_tty_password (pw);
  if (rc < 0) return EXECUTION_FAILURE;
  return bpw_create_account (&u, phc, create_group) == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
}

static int
bpw_add_fd_cmd (WORD_LIST *args)
{
  if (!args || !args->next) { bpw_error ("add-fd needs USER FD"); return EX_USAGE; }
  unsigned int parsed_fd;
  if (bpw_parse_id (args->next->word->word, &parsed_fd) < 0 || parsed_fd > 2147483647U)
    return EX_USAGE;
  int fd = (int) parsed_fd;
  bpw_user u; int create_group;
  if (bpw_init_add (&u, args->word->word, args->next->next, &create_group) < 0)
    { bpw_error ("add-fd: invalid account options"); return EX_USAGE; }
  bpw_secret_ref secret = { -1, 0, 0 };
  size_t secret_len = 0;
  int sr = bpw_read_fd_secret (fd, &secret, &secret_len);
  if (sr == 0)
    {
      if (secret_len == 0) { bpw_secret_clear (&secret); bpw_error ("empty password rejected"); return EXECUTION_FAILURE; }
      char phc[512];
      int rc = bpw_hash_secret_ref (&secret, phc, sizeof phc);
      bpw_secret_clear (&secret);
      if (rc < 0) return EXECUTION_FAILURE;
      return bpw_create_account (&u, phc, create_group) == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
    }
  if (sr != -2)
    return EXECUTION_FAILURE;
  unsigned char *pw = NULL; size_t pw_len = 0;
  if (bpw_read_fd_all (fd, &pw, &pw_len) < 0) return EXECUTION_FAILURE;
  if (pw_len == 0) { free (pw); bpw_error ("empty password rejected"); return EXECUTION_FAILURE; }
  char phc[512];
  int rc = bpw_hash_secret (pw, pw_len, phc, sizeof phc);
  bpw_wipe (pw, pw_len); free (pw);
  if (rc < 0) return EXECUTION_FAILURE;
  return bpw_create_account (&u, phc, create_group) == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
}

/* Own-account status records (a2-006, a2-007).

   /etc/shadow stays root-only, so an ordinary user's `passwd -S' and
   `chage -l' cannot read their own row.  Root publishes one record per
   non-root account under BPW_STATUS_DIR (BASHOS_ACCOUNT_STATUS_DIR in
   fixtures).  A record holds the account name and uid, the state P, L or
   NP, and the six aging day fields as integers.  It never holds a password
   field.  Each record is a root-owned regular file, mode 0440, with an
   access ACL that names only that account's uid: owner r, user:UID r,
   group none, mask r, other none.  The primary gid is not used, so
   accounts that share a primary group cannot read each other's records.

   A record also carries the device, inode, size, mtime and ctime of the
   shadow file it was read from.  The reader compares them with a fresh
   stat(2) of the shadow file, which needs no read access.  Any rewrite of
   /etc/shadow, by a tool that republishes or by one that does not, makes
   every record stale, and stale records are refused rather than shown.
   The reader also checks the record's owner, mode, link count and exact
   ACL, the directory's owner and mode, and the name and uid against
   /etc/passwd.  If any check fails the command fails; nothing from the
   file is printed.

   Publication takes the cooperative account-directory lock used by the
   writers here and by the shell tools, reads the shadow file until two
   fstat(2)s and a stat(2) agree, and replaces each record with rename(2)
   from a temp file whose ACL is set and verified before the rename.  A
   failure for one account removes that account's record.  If the
   filesystem has no POSIX ACL support, all records are removed and
   publication fails: there is no fallback to group or world read.

   Publication replaces and removes only status data: regular files that
   begin with the record magic line, under a supported account name or a
   +NAME.XXXXXX temp name.  Anything else in the directory is left alone
   and reported.  The system account files always use BPW_STATUS_DIR;
   BASHOS_ACCOUNT_STATUS_DIR names a directory only for other (fixture)
   account files, and never the system directory.  Root's account changes
   republish whether they commit or roll back, because either way the
   shadow file is relinked or replaced. */

static void
bpw_status_stamp (const struct stat *st, char *out, size_t outsz)
{
  snprintf (out, outsz, "%ju:%ju:%jd:%jd.%09ld:%jd.%09ld",
            (uintmax_t) st->st_dev, (uintmax_t) st->st_ino,
            (intmax_t) st->st_size,
            (intmax_t) st->st_mtim.tv_sec, (long) st->st_mtim.tv_nsec,
            (intmax_t) st->st_ctim.tv_sec, (long) st->st_ctim.tv_nsec);
}

/* The on-disk system.posix_acl_access value (little-endian version 2
   header, then tag/perm/id entries sorted by tag). */
static void
bpw_status_acl (unsigned int uid, unsigned char out[BPW_STATUS_ACL_LEN])
{
  static const struct { unsigned short tag, perm; int named; } ent[5] = {
    { 0x01, 4, 0 },   /* ACL_USER_OBJ  r-- */
    { 0x02, 4, 1 },   /* ACL_USER uid  r-- */
    { 0x04, 0, 0 },   /* ACL_GROUP_OBJ --- */
    { 0x10, 4, 0 },   /* ACL_MASK      r-- */
    { 0x20, 0, 0 },   /* ACL_OTHER     --- */
  };
  unsigned char *p = out;
  p[0] = 2; p[1] = p[2] = p[3] = 0; p += 4;
  for (int i = 0; i < 5; i++, p += 8)
    {
      unsigned int id = ent[i].named ? uid : 0xFFFFFFFFu;
      p[0] = ent[i].tag & 0xff; p[1] = ent[i].tag >> 8;
      p[2] = ent[i].perm & 0xff; p[3] = ent[i].perm >> 8;
      p[4] = id & 0xff; p[5] = (id >> 8) & 0xff;
      p[6] = (id >> 16) & 0xff; p[7] = (id >> 24) & 0xff;
    }
}

/* A record day value: -1 (empty shadow field) or 1 to 9 decimal digits. */
static int
bpw_status_day_ok (const char *s)
{
  if (!strcmp (s, "-1")) return 1;
  size_t n = strlen (s);
  if (n == 0 || n > 9) return 0;
  for (size_t i = 0; i < n; i++)
    if (s[i] < '0' || s[i] > '9') return 0;
  return 1;
}

/* Account names that get a record: the system's own rule, as useradd,
   usermod and newusers apply it (bashy-box grplib_valid_name, shadow's
   rule as Debian builds it): letters, digits, '_' and '.', then also '-',
   an optional final '$', not all digits, not "." or "..", at most 32
   characters.  Writer and readers use the same rule.  No such name
   contains '+', so the publisher's temp names (+NAME.XXXXXX) can never
   be taken for a record or collide with one. */
static int
bpw_status_name_ok (const char *s)
{
  if (!s || !*s || !strcmp (s, ".") || !strcmp (s, "..")) return 0;
  size_t n = strlen (s), digits = 0;
  if (n > 32) return 0;
  for (size_t i = 0; i < n; i++)
    {
      unsigned char c = (unsigned char) s[i];
      int alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
      if (c >= '0' && c <= '9') digits++;
      if (alnum || c == '_' || c == '.') continue;
      if (c == '-' && i > 0) continue;
      if (c == '$' && i > 0 && i == n - 1) continue;
      return 0;
    }
  return digits != n;
}

/* +NAME.XXXXXX, as bpw_status_write names its temp files. */
static int
bpw_status_temp_name (const char *s)
{
  size_t n = strlen (s);
  if (n < 9 || s[0] != '+' || s[n - 7] != '.') return 0;
  char name[40];
  if (n - 8 >= sizeof name) return 0;
  memcpy (name, s + 1, n - 8); name[n - 8] = '\0';
  return bpw_status_name_ok (name);
}

/* Is DIR entry NAME status data this publisher wrote?  Only a regular
   file whose contents begin with the record magic line counts (for a
   temp file, a possibly empty prefix of it).  Directories, symlinks,
   devices, and files with any other content are never replaced or
   removed, whatever their name.  1 ours, 0 not ours, -1 absent. */
static int
bpw_status_entry_ours (int dfd, const char *name)
{
  int temp = bpw_status_temp_name (name);
  if (!temp && !bpw_status_name_ok (name)) return 0;
  struct stat st, fst;
  if (fstatat (dfd, name, &st, AT_SYMLINK_NOFOLLOW) < 0)
    return errno == ENOENT ? -1 : 0;
  if (!S_ISREG (st.st_mode) || st.st_size > BPW_STATUS_MAX) return 0;
  int fd = openat (dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return 0;
  static const char magic[] = BPW_STATUS_MAGIC "\n";
  char head[sizeof magic];
  ssize_t n = -1;
  if (fstat (fd, &fst) == 0 && S_ISREG (fst.st_mode) &&
      fst.st_dev == st.st_dev && fst.st_ino == st.st_ino)
    n = pread (fd, head, sizeof magic - 1, 0);
  close (fd);
  if (n < 0) return 0;
  if ((size_t) n == sizeof magic - 1 && !memcmp (head, magic, sizeof magic - 1)) return 1;
  return temp && (size_t) n < sizeof magic - 1 && !memcmp (head, magic, (size_t) n);
}

/* NAME as it may be shown in a message: printable ASCII only. */
static const char *
bpw_status_shown (const char *s, char *buf, size_t bufsz)
{
  size_t i = 0;
  for (; s[i] && i + 1 < bufsz; i++)
    buf[i] = (s[i] > ' ' && s[i] < 0x7f) ? s[i] : '?';
  buf[i] = '\0';
  return buf;
}

/* The record directory: absolute, not a symlink, a root-owned directory
   that group and other cannot write.  Readers only search it (mode 0711),
   so they open it with O_PATH; the publisher also lists it. */
static int
bpw_status_dir_open (const char *dir, int search_only)
{
  if (!dir || dir[0] != '/') { errno = EINVAL; return -1; }
  int dfd = open (dir, (search_only ? O_PATH : O_RDONLY) | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (dfd < 0) return -1;
  struct stat st;
  if (fstat (dfd, &st) < 0 || !S_ISDIR (st.st_mode) || st.st_uid != 0 ||
      (st.st_mode & (S_IWGRP | S_IWOTH)))
    { close (dfd); errno = EPERM; return -1; }
  return dfd;
}

typedef struct {
  char state[3];
  char day[6][16];   /* last min max warn inactive expire */
} bpw_status_fields;

/* Parse a record for U.  Every line is required, in order, once. */
static int
bpw_status_parse (char *text, const bpw_user *u, bpw_status_fields *out,
                  char *stamp, size_t stampsz)
{
  static const char *const keys[] = {
    "user", "uid", "state", "last", "min", "max", "warn", "inactive",
    "expire", "shadow"
  };
  char *p = text, *line = strsep (&p, "\n");
  if (!line || strcmp (line, BPW_STATUS_MAGIC)) return -1;
  for (size_t k = 0; k < sizeof keys / sizeof keys[0]; k++)
    {
      line = strsep (&p, "\n");
      size_t kl = strlen (keys[k]);
      if (!line || !p || strncmp (line, keys[k], kl) || line[kl] != ' ')
        return -1;
      const char *v = line + kl + 1;
      unsigned int id;
      switch (k)
        {
        case 0: if (strcmp (v, u->name)) return -1; break;
        case 1: if (bpw_parse_id (v, &id) < 0 || id != u->uid) return -1; break;
        case 2:
          if (strcmp (v, "P") && strcmp (v, "L") && strcmp (v, "NP")) return -1;
          snprintf (out->state, sizeof out->state, "%s", v);
          break;
        case 9:
          if (strlen (v) >= stampsz) return -1;
          snprintf (stamp, stampsz, "%s", v);
          break;
        default:
          if (!bpw_status_day_ok (v)) return -1;
          snprintf (out->day[k - 3], sizeof out->day[k - 3], "%s", v);
        }
    }
  return *p ? -1 : 0;
}

/* Read U's published record.  0: verified; 1: no record (or no record
   directory); -1: a record exists but is stale, malformed or not protected
   as published.  Nothing is returned for -1. */
static int
bpw_status_record (const bpw_user *u, bpw_status_fields *out)
{
  if (!bpw_status_name_ok (u->name)) return 1;   /* never published */
  int dfd = bpw_status_dir_open (bpw_status_dir (), 1);
  if (dfd < 0) return errno == ENOENT ? 1 : -1;
  int fd = openat (dfd, u->name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  int saved = errno;
  close (dfd);
  if (fd < 0) return saved == ENOENT ? 1 : -1;

  int rc = -1;
  struct stat st;
  unsigned char acl[BPW_STATUS_ACL_LEN], want[BPW_STATUS_ACL_LEN + 1];
  char text[BPW_STATUS_MAX + 1];
  ssize_t n;
  if (fstat (fd, &st) < 0 || !S_ISREG (st.st_mode) || st.st_uid != 0 ||
      st.st_nlink != 1 || (st.st_mode & 07777) != 0440 ||
      st.st_size <= 0 || st.st_size > BPW_STATUS_MAX)
    goto out;
  bpw_status_acl (u->uid, acl);
  if (fgetxattr (fd, "system.posix_acl_access", want, sizeof want) != BPW_STATUS_ACL_LEN ||
      memcmp (want, acl, BPW_STATUS_ACL_LEN))
    goto out;
  n = read (fd, text, sizeof text);
  if (n != st.st_size || memchr (text, '\0', (size_t) n)) goto out;
  text[n] = '\0';

  char stamp[128], now[128];
  struct stat shadow_st;
  if (bpw_status_parse (text, u, out, stamp, sizeof stamp) < 0 ||
      stat (bpw_shadow_path (), &shadow_st) < 0)
    goto out;
  bpw_status_stamp (&shadow_st, now, sizeof now);
  if (strcmp (stamp, now)) goto out;
  rc = 0;
out:
  close (fd);
  return rc;
}

/* Read a whole account file into a NUL-terminated buffer.  STAMP, when
   given, receives the file identity; the read is repeated until fstat
   before and after the read and stat of the path agree. */
static int
bpw_status_slurp (const char *path, char **buf, size_t *len, char *stamp, size_t stampsz)
{
  for (int attempt = 0; attempt < 20; attempt++)
    {
      bpw_check_signals ();
      int fd = open (path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
      if (fd < 0) return -1;
      struct stat a, b, c;
      if (fstat (fd, &a) < 0 || !S_ISREG (a.st_mode) ||
          a.st_size < 0 || a.st_size > (off_t) BPW_STATUS_SOURCE_MAX)
        { close (fd); errno = EINVAL; return -1; }
      size_t cap = (size_t) a.st_size + 1, n = 0;
      char *data = malloc (cap + 1);
      if (!data) { close (fd); return -1; }
      for (;;)
        {
          if (n == cap) { n = cap + 1; break; }   /* grew while read */
          ssize_t r = read (fd, data + n, cap - n);
          if (r < 0 && errno == EINTR) continue;
          if (r < 0) { int e = errno; bpw_wipe (data, cap + 1); free (data); close (fd); errno = e; return -1; }
          if (r == 0) break;
          n += (size_t) r;
        }
      char sa[128], sb[128], sc[128];
      int stable = n <= (size_t) a.st_size && fstat (fd, &b) == 0 &&
                   stat (path, &c) == 0;
      close (fd);
      if (stable)
        {
          bpw_status_stamp (&a, sa, sizeof sa);
          bpw_status_stamp (&b, sb, sizeof sb);
          bpw_status_stamp (&c, sc, sizeof sc);
          stable = n == (size_t) a.st_size && !strcmp (sa, sb) && !strcmp (sa, sc);
        }
      if (stable && stamp)
        {
          /* File times come from the coarse clock.  A change in the same
             clock tick as the stamp could leave every stamp field as it
             was, so wait until the clock has passed the file's ctime and
             mtime: any later change then gives a newer ctime.  Times far
             in the future (the clock was set back) are not waited for. */
          struct timespec now;
          if (clock_gettime (CLOCK_REALTIME_COARSE, &now) == 0)
            for (int t = 0; t < 2 && stable; t++)
              {
                const struct timespec *ft = t ? &a.st_mtim : &a.st_ctim;
                int passed = now.tv_sec > ft->tv_sec ||
                             (now.tv_sec == ft->tv_sec && now.tv_nsec > ft->tv_nsec);
                if (!passed && ft->tv_sec - now.tv_sec < 2) stable = 0;
              }
        }
      if (stable)
        {
          if (memchr (data, '\0', n))
            { bpw_wipe (data, cap + 1); free (data); errno = EINVAL; return -1; }
          data[n] = '\0';
          if (stamp) snprintf (stamp, stampsz, "%s", sa);
          *buf = data; *len = n;
          return 0;
        }
      bpw_wipe (data, cap + 1);
      free (data);
      struct timespec delay = { .tv_sec = 0, .tv_nsec = 10000000 };
      (void) nanosleep (&delay, NULL);
    }
  errno = EAGAIN;
  return -1;
}

/* The shadow row for NAME, split into 9 fields (8 accepted: no reserved).
   Returns 0 found, 1 absent, -1 malformed. */
static int
bpw_status_shadow_row (const char *shadow, const char *name, char *row, size_t rowsz,
                       char *field[9])
{
  size_t nl = strlen (name);
  for (const char *p = shadow; *p; )
    {
      const char *e = strchr (p, '\n');
      size_t len = e ? (size_t) (e - p) : strlen (p);
      if (len > nl && p[nl] == ':' && !memcmp (p, name, nl))
        {
          if (len >= rowsz) return -1;
          memcpy (row, p, len); row[len] = '\0';
          char *rest = row;
          int count = 0;
          while (rest && count < 9) field[count++] = strsep (&rest, ":");
          if (rest || count < 8) return -1;
          if (count == 8) field[8] = (char *) "";
          return 0;
        }
      p += len + (e ? 1 : 0);
    }
  return 1;
}

/* Build NAME's record into BODY.  0 ok, -1 shadow row unusable, 1 no row. */
static int
bpw_status_body (const char *shadow, const char *name, unsigned int uid,
                 const char *stamp, char *body, size_t bodysz)
{
  char row[2048], *f[9];
  int r = bpw_status_shadow_row (shadow, name, row, sizeof row, f);
  if (r != 0) { bpw_wipe (row, sizeof row); return r; }
  const char *state = !*f[1] ? "NP" : (f[1][0] == '!' || f[1][0] == '*') ? "L" : "P";
  const char *day[6];
  for (int i = 0; i < 6; i++)
    {
      /* An empty field and a literal -1 both mean "not set"; the root
         paths of passwd -S and chage -l show them the same way. */
      day[i] = *f[2 + i] ? f[2 + i] : "-1";
      if (!bpw_status_day_ok (day[i]))
        { bpw_wipe (row, sizeof row); return -1; }
    }
  int n = snprintf (body, bodysz,
                    BPW_STATUS_MAGIC "\nuser %s\nuid %u\nstate %s\nlast %s\nmin %s\n"
                    "max %s\nwarn %s\ninactive %s\nexpire %s\nshadow %s\n",
                    name, uid, state, day[0], day[1], day[2], day[3], day[4], day[5], stamp);
  bpw_wipe (row, sizeof row);
  return n > 0 && (size_t) n < bodysz ? 0 : -1;
}

/* Replace DIR/NAME.  0 ok, -1 error, -2 the filesystem has no POSIX ACLs,
   -3 DIR/NAME exists and is not a status record (left in place). */
static int
bpw_status_write (int dfd, const char *dir, const char *name, unsigned int uid,
                  const char *body)
{
  if (bpw_status_entry_ours (dfd, name) == 0) return -3;
  char tmp[600];
  int n = snprintf (tmp, sizeof tmp, "%s/+%s.XXXXXX", dir, name);
  if (n <= 0 || (size_t) n >= sizeof tmp) { errno = ENAMETOOLONG; return -1; }
  int fd = mkstemp (tmp);
  if (fd < 0) return -1;
  const char *base = strrchr (tmp, '/') + 1;
  unsigned char acl[BPW_STATUS_ACL_LEN], back[BPW_STATUS_ACL_LEN + 1];
  bpw_status_acl (uid, acl);
  size_t len = strlen (body), off = 0;
  struct stat st, at;
  int rc = -1;
  if (fcntl (fd, F_SETFD, FD_CLOEXEC) < 0 || fchown (fd, 0, 0) < 0 ||
      fchmod (fd, 0400) < 0)
    goto fail;
  while (off < len)
    {
      ssize_t w = write (fd, body + off, len - off);
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) goto fail;
      off += (size_t) w;
    }
  if (fsetxattr (fd, "system.posix_acl_access", acl, sizeof acl, 0) < 0)
    {
      if (errno == ENOTSUP || errno == EOPNOTSUPP) rc = -2;
      goto fail;
    }
  if (fgetxattr (fd, "system.posix_acl_access", back, sizeof back) != BPW_STATUS_ACL_LEN ||
      memcmp (back, acl, sizeof acl) || fstat (fd, &st) < 0 ||
      st.st_uid != 0 || st.st_gid != 0 || (st.st_mode & 07777) != 0440 ||
      fsync (fd) < 0 ||
      fstatat (dfd, base, &at, AT_SYMLINK_NOFOLLOW) < 0 ||
      at.st_dev != st.st_dev || at.st_ino != st.st_ino)
    { errno = EPERM; goto fail; }
  if (close (fd) < 0) { fd = -1; goto fail; }
  fd = -1;
  /* Recheck just before the rename: only root can add entries here. */
  if (bpw_status_entry_ours (dfd, name) == 0) { rc = -3; goto fail; }
  if (renameat (dfd, base, dfd, name) < 0) goto fail;
  return 0;
fail:
  {
    int saved = errno;
    if (fd >= 0) close (fd);
    (void) unlinkat (dfd, base, 0);
    errno = saved;
  }
  return rc;
}

typedef struct { char name[64]; int keep; } bpw_status_name;

/* Remove the status records and leftover temp files of DIR that KEEP does
   not name.  Any other entry (a foreign file, a directory, a symlink) is
   left alone and reported.  0 ok, 1 something was left or could not be
   removed, -1 the directory could not be listed. */
static int
bpw_status_prune (int dfd, const char *dir, const bpw_status_name *keep, size_t nkeep)
{
  int dup_fd = dup (dfd);
  if (dup_fd < 0) return -1;
  DIR *d = fdopendir (dup_fd);
  if (!d) { close (dup_fd); return -1; }
  int bad = 0;
  struct dirent *de;
  errno = 0;
  while ((de = readdir (d)))
    {
      if (!strcmp (de->d_name, ".") || !strcmp (de->d_name, "..")) continue;
      int kept = 0;
      for (size_t i = 0; i < nkeep && !kept; i++)
        kept = keep[i].keep && !strcmp (keep[i].name, de->d_name);
      if (kept) continue;
      char shown[80];
      int ours = bpw_status_entry_ours (dfd, de->d_name);
      if (ours == 0)
        {
          bpw_error ("account status: unexpected entry %s left in %s",
                         bpw_status_shown (de->d_name, shown, sizeof shown), dir);
          bad = 1;
        }
      else if (ours > 0 && unlinkat (dfd, de->d_name, 0) < 0 && errno != ENOENT)
        {
          bpw_error ("account status: cannot remove %s/%s: %s", dir,
                         bpw_status_shown (de->d_name, shown, sizeof shown), strerror (errno));
          bad = 1;
        }
      errno = 0;
    }
  int list_error = errno;
  closedir (d);
  if (list_error) { errno = list_error; return -1; }
  return bad;
}

/* 0 published; 1 some accounts not published (their records removed) or
   an unexpected entry left in the directory; 2 nothing published (all
   records removed); 3 no POSIX ACL support (all records removed).  Caller
   is root. */
static int
bpw_publish_status_locked (int dfd)
{
  const char *dir = bpw_status_dir ();
  char *shadow = NULL, *passwd = NULL;
  size_t shadow_len = 0, passwd_len = 0;
  char stamp[128], shown[80];
  bpw_status_name *seen = NULL;   /* every account row handled, first row wins */
  size_t nseen = 0, cap = 0, skipped = 0;
  int rc = 0;

  if (bpw_status_slurp (bpw_shadow_path (), &shadow, &shadow_len, stamp, sizeof stamp) < 0)
    {
      int saved = errno;
      /* No shadow file (pwunconv): no account has a status to show. */
      rc = saved == ENOENT ? 0 : 2;
      if (rc)
        bpw_error ("account status: read %s: %s", bpw_shadow_path (), strerror (saved));
      goto prune;
    }
  if (bpw_status_slurp (bpw_passwd_path (), &passwd, &passwd_len, NULL, 0) < 0)
    {
      bpw_error ("account status: read %s: %s", bpw_passwd_path (), strerror (errno));
      rc = 2;
      goto prune;
    }

  for (char *p = passwd, *line; (line = strsep (&p, "\n")); )
    {
      char *fields[7];
      unsigned int uid, gid;
      /* The rows bpw_lookup_user (the reader) accepts, in the same order. */
      if (!*line || bpw_passwd_fields (line, fields) < 0 ||
          bpw_parse_id (fields[2], &uid) < 0 || bpw_parse_id (fields[3], &gid) < 0)
        continue;
      int dup = 0;
      for (size_t i = 0; i < nseen && !dup; i++) dup = !strcmp (seen[i].name, fields[0]);
      if (dup) continue;
      if (nseen == cap)
        {
          size_t ncap = cap ? cap * 2 : 32;
          bpw_status_name *ns = realloc (seen, ncap * sizeof *ns);
          if (!ns) { bpw_error ("account status: out of memory"); rc = 2; nseen = 0; goto prune; }
          seen = ns; cap = ncap;
        }
      /* The name is claimed even when it gets no record (root, an
         unsupported name, an unusable row): a later row with the same
         name is not the account the reader finds. */
      bpw_status_name *e = &seen[nseen++];
      snprintf (e->name, sizeof e->name, "%s", fields[0]);
      e->keep = 0;
      if (uid == 0) continue;
      if (!bpw_status_name_ok (fields[0]))
        {
          bpw_error ("account status: %s: name not supported; not published",
                         bpw_status_shown (fields[0], shown, sizeof shown));
          rc = 1; skipped++;
          continue;
        }
      char body[BPW_STATUS_MAX];
      int b = bpw_status_body (shadow, fields[0], uid, stamp, body, sizeof body);
      if (b == 1) continue;
      if (b < 0)
        {
          bpw_error ("account status: %s: shadow entry is not in the expected form; not published", fields[0]);
          rc = 1; skipped++;
          continue;
        }
      int w = bpw_status_write (dfd, dir, fields[0], uid, body);
      if (w == -2)
        {
          bpw_error ("account status: %s has no POSIX ACL support; own-account status is not published", dir);
          rc = 3;
          nseen = 0;
          goto prune;
        }
      if (w == -3)
        {
          bpw_error ("account status: %s/%s is not a status record; left in place, %s not published",
                         dir, fields[0], fields[0]);
          rc = 1; skipped++;
          e->keep = 1;   /* not ours: never removed, reported once */
          continue;
        }
      if (w < 0)
        {
          bpw_error ("account status: %s: %s; not published", fields[0], strerror (errno));
          rc = 1; skipped++;
          continue;
        }
      e->keep = 1;
    }
prune:
  {
    int pr = bpw_status_prune (dfd, dir, seen, nseen);
    if (pr < 0)
      bpw_error ("account status: cannot list %s: %s", dir, strerror (errno));
    if (pr != 0 && rc == 0) rc = 1;
  }
  if (fsync (dfd) < 0 && rc == 0) rc = 1;
  if (rc == 1 && skipped)
    bpw_error ("account status: partly published; %zu account%s not published",
                   skipped, skipped == 1 ? "" : "s");
  if (shadow) { bpw_wipe (shadow, shadow_len); free (shadow); }
  free (passwd);
  free (seen);
  return rc;
}

/* The system's account files publish to BPW_STATUS_DIR; other account
   files only to a directory named by BASHOS_ACCOUNT_STATUS_DIR. */
static int
bpw_status_paths_ok (void)
{
  return bpw_current_environment->status_system ||
         bpw_current_environment->status_dir_explicit;
}

/* Returns the bpw_publish_status_locked code, or -1 when the directory is
   missing (MISSING_OK) and -2 for lock/directory errors. */
static int
bpw_publish_status_run (int missing_ok)
{
  const char *paths[] = { bpw_shadow_path (), bpw_passwd_path () };
  bpw_dir_locks locks = { 0 };
  int rc = -2, dfd = -1;
  begin_unwind_frame ("passwd status lock");
  add_unwind_protect (bpw_unlock_dirs, &locks);
  if (bpw_lock_dirs (&locks, paths, 2) < 0)
    { bpw_error ("account status: cannot lock account directory: %s", strerror (errno)); goto done; }
  dfd = bpw_status_dir_open (bpw_status_dir (), 0);
  if (dfd < 0)
    {
      if (errno == ENOENT && missing_ok) rc = -1;
      else bpw_error ("account status: %s: %s", bpw_status_dir (),
                          errno == EPERM ? "not a root-owned directory closed to group and other writes" : strerror (errno));
      goto done;
    }
  if (!bpw_current_environment->status_system)
    {
      /* Other account files never go into the system record directory,
         under whatever path it is named. */
      struct stat named, sys;
      if (fstat (dfd, &named) < 0 ||
          (stat (BPW_STATUS_DIR, &sys) == 0 &&
           named.st_dev == sys.st_dev && named.st_ino == sys.st_ino))
        {
          bpw_error ("account status: %s is the system record directory; only /etc/passwd and /etc/shadow are published there",
                         bpw_status_dir ());
          close (dfd);
          goto done;
        }
    }
  rc = bpw_publish_status_locked (dfd);
  close (dfd);
done:
  run_unwind_frame ("passwd status lock");
  return rc;
}

/* passwd publish-status: root only, no arguments. */
static int
bpw_publish_status_cmd (WORD_LIST *args)
{
  if (args) { bpw_error ("publish-status takes no arguments"); return EX_USAGE; }
  if (getuid () || geteuid ())
    { bpw_error ("Permission denied."); return EXECUTION_FAILURE; }
  if (!bpw_status_paths_ok ())
    {
      bpw_error ("account status: set BASHOS_ACCOUNT_STATUS_DIR to publish account files other than /etc/passwd and /etc/shadow");
      return EX_USAGE;
    }
  if (bpw_current_environment->status_dir_ignored)
    bpw_error ("account status: BASHOS_ACCOUNT_STATUS_DIR is ignored for /etc/passwd and /etc/shadow; publishing to %s",
                   BPW_STATUS_DIR);
  int rc = bpw_publish_status_run (0);
  return rc == 0 ? EXECUTION_SUCCESS : rc == 3 ? 3 : EXECUTION_FAILURE;
}

/* After a change made as root, committed or rolled back (both rewrite or
   relink the account files).  The record directory exists only on a
   system that publishes (bash-os /init creates it); elsewhere this does
   nothing.  A failure is reported; the account change stands and readers
   refuse the stale records. */
static void
bpw_republish (void)
{
  if (geteuid () != 0 || !bpw_status_paths_ok ()) return;
  int rc = bpw_publish_status_run (1);
  if (rc == 1)
    bpw_error ("warning: account status was only partly republished; "
                   "the accounts named above cannot use their own passwd -S and chage -l");
  else if (rc > 1 || rc == -2)
    bpw_error ("warning: account status was not republished; "
                   "users' own passwd -S and chage -l fail until `passwd publish-status' succeeds");
}

/* passwd published-status [USER]: the verified record fields for the
   caller's own account, as NAME STATE LAST MIN MAX WARN INACTIVE EXPIRE.
   chage -l uses it when /etc/shadow is unreadable.  Exit 1 when the
   account is not the caller's or there is no record, 3 when a record is
   stale or invalid. */
static int
bpw_published_status_cmd (WORD_LIST *args)
{
  if (args && args->next) return EX_USAGE;
  struct passwd *caller = args ? NULL : getpwuid (getuid ());
  const char *name = args ? args->word->word : caller ? caller->pw_name : NULL;
  bpw_user u;
  if (!name || !bpw_status_name_ok (name) || bpw_lookup_user (name, &u, "/bin/sh") < 0)
    { bpw_error ("unknown user"); return EXECUTION_FAILURE; }
  if (getuid () && getuid () != u.uid)
    { bpw_error ("Permission denied."); return EXECUTION_FAILURE; }
  bpw_status_fields sf;
  int r = bpw_status_record (&u, &sf);
  if (r > 0) { bpw_error ("no published account status for %s", u.name); return EXECUTION_FAILURE; }
  if (r < 0) { bpw_error ("account status for %s is out of date or invalid", u.name); return 3; }
  printf ("%s %s %s %s %s %s %s %s\n", u.name, sf.state, sf.day[0], sf.day[1],
          sf.day[2], sf.day[3], sf.day[4], sf.day[5]);
  return EXECUTION_SUCCESS;
}

/* shadow-utils' refusal of another user's account. */
static int
bpw_not_yours (const char *name)
{
  bpw_error ("You may not view or modify password information for %s.", name);
  return EXECUTION_FAILURE;
}

/* The line of passwd -S for NAME with FIELD, the shadow fields after the
   name. */
static void
bpw_status_line (const char *name, char *const field[7])
{
  const char *hash = field[0];
  char date[32] = "-1";
  unsigned int days;
  if (bpw_parse_id (field[1], &days) == 0)
    {
      time_t stamp = (time_t)days * 86400LL;
      struct tm tm;
      if (gmtime_r (&stamp, &tm)) strftime (date, sizeof date, "%Y-%m-%d", &tm);
    }
  printf ("%s %s %s", name, !*hash ? "NP" : (*hash == '!' || *hash == '*') ? "L" : "P", date);
  for (int i = 2; i <= 5; i++) printf (" %s", *field[i] ? field[i] : "-1");
  putchar ('\n');
}

/* passwd -S -a: every account, in the order of the passwd file. */
static int
bpw_status_all (void)
{
  if (getuid ()) { bpw_error ("Permission denied."); return EXECUTION_FAILURE; }
  FILE *users = fopen (bpw_passwd_path (), "r");
  if (!users)
    { bpw_error ("%s: %s", bpw_passwd_path (), strerror (errno)); return EXECUTION_FAILURE; }
  FILE *shadow = fopen (bpw_shadow_path (), "r");
  if (!shadow)
    {
      bpw_error ("%s: %s", bpw_shadow_path (), strerror (errno));
      fclose (users);
      return EXECUTION_FAILURE;
    }
  char *user = NULL, *line = NULL;
  size_t usercap = 0, cap = 0;
  while (getline (&user, &usercap, users) >= 0)
    {
      char *name_end = strchr (user, ':');
      if (!name_end || name_end == user || *user == '#') continue;
      size_t len = (size_t) (name_end - user);
      int found = 0;
      rewind (shadow);
      while (!found && getline (&line, &cap, shadow) >= 0)
        {
          char *rest = line + len + 1, *field[7];
          if (strncmp (line, user, len + 1)) continue;
          for (int i = 0; i < 7; i++) field[i] = strsep (&rest, ":\n");
          if (!field[6]) break;
          *name_end = '\0';
          bpw_status_line (user, field);
          found = 1;
        }
      if (!found)
        {
          /* No shadow row: the passwd file's own field gives the state. */
          char hash = name_end[1];
          printf ("%.*s %s\n", (int) len, user,
                  hash == ':' ? "NP" : hash == '!' || hash == '*' ? "L" : "P");
        }
    }
  free (user);
  bpw_wipe (line, cap);
  free (line);
  fclose (shadow);
  fclose (users);
  return EXECUTION_SUCCESS;
}

static int
bpw_status (WORD_LIST *args)
{
  struct passwd *caller = args ? NULL : getpwuid (getuid ());
  const char *name = args ? args->word->word : caller ? caller->pw_name : NULL;
  bpw_user u;
  if (!name)
    { bpw_error ("Cannot determine your user name."); return EXECUTION_FAILURE; }
  if (bpw_require_user (name, &u, 0) < 0) return EXECUTION_FAILURE;
  if (getuid () && getuid () != u.uid)
    return bpw_not_yours (name);
  FILE *f = fopen (bpw_shadow_path (), "r");
  if (!f)
    {
      int saved = errno;
      /* An ordinary user cannot open the shadow file; show the record root
         published for this account, or keep today's refusal. */
      if (getuid () && (saved == EACCES || saved == EPERM) && bpw_status_name_ok (u.name))
        {
          bpw_status_fields sf;
          int r = bpw_status_record (&u, &sf);
          if (r == 0)
            {
              char date[32] = "-1";
              unsigned int days;
              if (bpw_parse_id (sf.day[0], &days) == 0)
                {
                  time_t stamp = (time_t)days * 86400LL;
                  struct tm tm;
                  if (gmtime_r (&stamp, &tm)) strftime (date, sizeof date, "%Y-%m-%d", &tm);
                }
              printf ("%s %s %s %s %s %s %s\n", u.name, sf.state, date,
                      sf.day[1], sf.day[2], sf.day[3], sf.day[4]);
              return EXECUTION_SUCCESS;
            }
          if (r < 0)
            {
              bpw_error ("account status for %s is out of date or invalid", u.name);
              return EXECUTION_FAILURE;
            }
        }
      bpw_error ("%s", strerror (saved));
      return EXECUTION_FAILURE;
    }
  char *line = NULL; size_t cap = 0;
  int rc = EXECUTION_FAILURE;
  while (getline (&line, &cap, f) >= 0)
    {
      char *rest = line, *field[7];
      if (strcmp (strsep (&rest, ":"), u.name)) continue;
      for (int i = 0; i < 7; i++)
        field[i] = strsep (&rest, ":\n");
      if (!field[6]) break;
      bpw_status_line (u.name, field);
      rc = EXECUTION_SUCCESS;
      break;
    }
  if (rc != EXECUTION_SUCCESS)
    bpw_error ("%s: no shadow entry for %s", bpw_shadow_path (), u.name);
  free (line);
  fclose (f);
  return rc;
}

extern char *passwd_doc[];

/* shadow-utils passwd's usage refusal, exit 2. */
static int
bpw_option_usage (void)
{
  fputs ("Usage: passwd [options] [LOGIN]\n"
         "Try 'passwd --help' for more information.\n", stderr);
  return EX_USAGE;
}

static int
bpw_help (void)
{
  /* Debian's passwd --help starts with its usage line (guest pass 50,
     G243); this builtin's own forms follow. */
  puts ("Usage: passwd [options] [LOGIN]");
  puts ("");
  for (char **d = passwd_doc; *d; d++) puts (*d);
  return EXECUTION_SUCCESS;
}

/* shadow-utils passwd's refusal of an option or its argument, exit 6
   (E_BAD_ARG). */
static int
bpw_option_bad (void)
{
  fputs ("Usage: passwd [options] [LOGIN]\n"
         "Try 'passwd --help' for more information.\n", stderr);
  return 6;
}

/* A day count as shadow-utils passwd reads one: a C integer (decimal,
   0x hex or 0 octal, optional sign), at least -1. */
static int
bpw_option_days (const char *arg, long long *out)
{
  char *end;
  errno = 0;
  long long v = strtoll (arg, &end, 0);
  if (end == arg || *end || errno == ERANGE || v < -1 || v > LONG_MAX)
    {
      bpw_error ("invalid numeric argument '%s'", arg);
      return -1;
    }
  *out = v;
  return 0;
}

/* shadow-utils 4.17 long options, so an abbreviation is ambiguous or
   unique as it is there; KEY 0 marks one this passwd does not provide. */
static const struct { const char *name; int key; int has_arg; } bpw_long_options[] = {
  { "all", 'a', 0 }, { "delete", 'd', 0 }, { "expire", 'e', 0 }, { "help", 'h', 0 },
  { "keep-tokens", 0, 0 }, { "inactive", 'i', 1 }, { "lock", 'l', 0 },
  { "mindays", 'n', 1 }, { "quiet", 'q', 0 }, { "repository", 0, 1 },
  { "root", 0, 1 }, { "prefix", 0, 1 }, { "status", 'S', 0 }, { "unlock", 'u', 0 },
  { "warndays", 'w', 1 }, { "maxdays", 'x', 1 }, { "stdin", 0, 0 },
};

/* passwd [-S [-a]] [-l|-u|-d|-e] [-n MIN] [-x MAX] [-w WARN] [-i INACTIVE] [-q]
   [LOGIN] in shadow-utils' syntax: clustered short options, attached or
   separate arguments, unique long-option prefixes, --opt=ARG, operands in
   any position and "--".  -S stands alone; -l/-u/-d/-e combine with each
   other and with the aging options (r95-q-006, r95-q-007). */
static int
bpw_options (WORD_LIST *list)
{
  int status = 0, all = 0, quiet = 0, actions = 0;
  bpw_aging ag = { { 0 } };
  const char *operand[2] = { NULL, NULL };
  int noperands = 0, only_operands = 0;
  for (WORD_LIST *w = list; w; w = w->next)
    {
      char *word = w->word->word;
      if (only_operands || word[0] != '-' || !word[1])
        {
          if (noperands < 2) operand[noperands] = word;
          noperands++;
          continue;
        }
      if (!strcmp (word, "--")) { only_operands = 1; continue; }
      for (char *c = word + 1; *c; c++)
        {
          int key, has_arg;
          const char *arg = NULL;
          char shown[3] = { '-', *c, 0 };
          const char *display = shown;
          if (word[1] == '-')
            {
              const char *name = word + 2, *eq = strchr (name, '=');
              size_t len = eq ? (size_t) (eq - name) : strlen (name);
              int match = -1, matches = 0;
              for (size_t i = 0; i < sizeof bpw_long_options / sizeof bpw_long_options[0]; i++)
                if (!strncmp (bpw_long_options[i].name, name, len))
                  {
                    if (strlen (bpw_long_options[i].name) == len) { match = (int) i; matches = 1; break; }
                    match = (int) i; matches++;
                  }
              if (matches != 1)
                {
                  bpw_error (matches ? "option '--%.*s' is ambiguous" : "unrecognized option '--%.*s'",
                                 (int) len, name);
                  return bpw_option_bad ();
                }
              key = bpw_long_options[match].key;
              has_arg = bpw_long_options[match].has_arg;
              display = word;
              if (!key)
                {
                  bpw_error ("option '--%s' is not supported", bpw_long_options[match].name);
                  return bpw_option_bad ();
                }
              if (eq && !has_arg)
                {
                  bpw_error ("option '--%s' doesn't allow an argument", bpw_long_options[match].name);
                  return bpw_option_bad ();
                }
              if (eq) arg = eq + 1;
              c = word + strlen (word) - 1;   /* the whole word is consumed */
            }
          else
            {
              key = *c;
              if (!strchr ("aSludeqhnxwikrRPs", key))
                {
                  bpw_error ("invalid option -- '%c'", key);
                  return bpw_option_bad ();
                }
              if (strchr ("krRPs", key))
                {
                  bpw_error ("option '-%c' is not supported", key);
                  return bpw_option_bad ();
                }
              has_arg = strchr ("nxwi", key) != NULL;
              if (has_arg && c[1]) { arg = c + 1; c = word + strlen (word) - 1; }
            }
          if (has_arg && !arg)
            {
              if (!w->next)
                {
                  if (word[1] == '-') bpw_error ("option '%s' requires an argument", display);
                  else bpw_error ("option requires an argument -- '%c'", key);
                  return bpw_option_bad ();
                }
              w = w->next;
              arg = w->word->word;
            }
          switch (key)
            {
            case 'h': return bpw_help ();
            case 'S': status = 1; break;
            case 'a': all = 1; break;
            case 'q': quiet = 1; break;
            case 'd': actions |= BPW_ACT_DELETE; break;
            case 'u': actions |= BPW_ACT_UNLOCK; break;
            case 'l': actions |= BPW_ACT_LOCK; break;
            case 'e': actions |= BPW_ACT_EXPIRE; break;
            default:
              {
                int field = key == 'n' ? BPW_AGE_MIN : key == 'x' ? BPW_AGE_MAX :
                            key == 'w' ? BPW_AGE_WARN : BPW_AGE_INACT;
                if (bpw_option_days (arg, &ag.value[field]) < 0) return bpw_option_bad ();
                ag.set[field] = 1;
              }
            }
        }
    }
  int aging = ag.set[0] || ag.set[1] || ag.set[2] || ag.set[3];
  if (noperands > 1 || (status && (actions || aging)) ||
      (all && (!status || noperands)) || ((actions || aging) && noperands == 0))
    return bpw_option_usage ();
  if (all) return bpw_status_all ();
  if (status)
    {
      if (noperands == 0) return bpw_status (NULL);
      WORD_DESC wd = { .word = (char *) operand[0] };
      WORD_LIST wl = { .next = NULL, .word = &wd };
      return bpw_status (&wl);
    }
  if (!actions && !aging) return bpw_login_cmd (operand[0], quiet);
  if (getuid ()) { bpw_error ("Permission denied."); return EXECUTION_FAILURE; }
  const char *name = operand[0];
  bpw_user target;
  if (bpw_require_user (name, &target, 1) < 0) return EXECUTION_FAILURE;
  /* One rewrite for every action and aging field, so a refused -u
     leaves the row as it was (r95-q-007). */
  int rc = bpw_option_transaction (name, actions, &ag);
  if (rc == EXECUTION_SUCCESS && !quiet)
    { puts ("passwd: password changed."); fflush (stdout); }
  return rc;
}

static int
bpw_dispatch (WORD_LIST *list)
{
  if (!list) return bpw_login_cmd (NULL, 0);
  const char *cmd = list->word->word;
  if (strcmp (cmd, "--help") == 0 || strcmp (cmd, "-h") == 0)
    return bpw_help ();
  WORD_LIST *args = list->next;
  if (cmd[0] == '-' && cmd[1]) return bpw_options (list);
  if (strcmp (cmd, "add") == 0) return bpw_add_cmd (args);
  if (strcmp (cmd, "add-fd") == 0) return bpw_add_fd_cmd (args);
  if (strcmp (cmd, "change") == 0) return bpw_change_cmd (args);
  if (strcmp (cmd, "set") == 0) return bpw_set_cmd (args);
  if (strcmp (cmd, "set-fd") == 0) return bpw_set_fd_cmd (args);
  if (strcmp (cmd, "delete") == 0) return bpw_delete_cmd (args);
  if (strcmp (cmd, "lock") == 0) return bpw_lock_cmd (args);
  if (strcmp (cmd, "unlock") == 0) return bpw_unlock_cmd (args);
  if (strcmp (cmd, "list") == 0) return bpw_list_cmd (args);
  if (strcmp (cmd, "expire") == 0) return bpw_expire_cmd (args);
  if (strcmp (cmd, "info") == 0) return bpw_info_cmd (args);
  if (strcmp (cmd, "publish-status") == 0) return bpw_publish_status_cmd (args);
  if (strcmp (cmd, "published-status") == 0) return bpw_published_status_cmd (args);
  if (strcmp (cmd, "serve") == 0) return bpw_serve_cmd (args);
  if (strcmp (cmd, "verify") == 0) return bpw_verify_cmd (args);
  if (strcmp (cmd, "verify-fd") == 0) return bpw_verify_fd_cmd (args);
  /* shadow-utils lets LOGIN precede the options (passwd LOGIN -x 3).  A
     first word naming one of the subcommands above is always that
     subcommand; any other first word is LOGIN (r95-q-007, r134-a6-026).
     An account named like a subcommand is reached with the options first
     or after "--" (passwd -l -- lock). */
  return bpw_options (list);
}

static void
bpw_environment_cleanup (void *arg)
{
  bpw_environment *environment = arg;
  bpw_current_environment = environment->previous;
  free (environment->passwd_path);
  free (environment->shadow_path);
  free (environment->group_path);
  free (environment->lock_dir);
  free (environment->user);
  free (environment->status_dir);
  free (environment->socket_path);
}

int
passwd_builtin (WORD_LIST *list)
{
  bpw_environment environment = { .previous = bpw_current_environment };
  int rc = EXECUTION_FAILURE;
  begin_unwind_frame ("passwd environment snapshot");
  add_unwind_protect (bpw_environment_cleanup, &environment);
  environment.passwd_path = strdup (bpw_configured_passwd_path ());
  environment.shadow_path = strdup (bpw_configured_shadow_path ());
  environment.group_path = strdup (bpw_configured_group_path ());
  environment.lock_dir = strdup (bpw_configured_lock_dir ());
  const char *user = getenv ("USER");
  environment.user = strdup (user && *user ? user : "root");
  /* The system's account files always publish to, and read from, the
     system record directory: an exported BASHOS_ACCOUNT_STATUS_DIR cannot
     divert or widen what a real account change publishes or prunes.  Only
     other (fixture) account files use a directory named there. */
  const char *status_dir = getenv ("BASHOS_ACCOUNT_STATUS_DIR");
  int status_named = status_dir && *status_dir;
  environment.status_system =
    environment.passwd_path && environment.shadow_path &&
    !strcmp (environment.shadow_path, "/etc/shadow") &&
    !strcmp (environment.passwd_path, "/etc/passwd");
  environment.status_dir_explicit = status_named && !environment.status_system;
  environment.status_dir_ignored = status_named && environment.status_system &&
                                   strcmp (status_dir, BPW_STATUS_DIR) != 0;
  environment.status_dir = strdup (environment.status_dir_explicit ? status_dir : BPW_STATUS_DIR);
  const char *socket_path = getenv ("BPW_PASSWD_SOCKET");
  environment.socket_path = strdup (socket_path && *socket_path ? socket_path : BPW_SOCKET);
  if (!environment.passwd_path || !environment.shadow_path ||
      !environment.group_path || !environment.lock_dir || !environment.user ||
      !environment.status_dir || !environment.socket_path)
    bpw_error ("cannot copy account environment: out of memory");
  else
    {
      bpw_current_environment = &environment;
      rc = bpw_dispatch (list);
    }
  run_unwind_frame ("passwd environment snapshot");
  return rc;
}

char *passwd_doc[] = {
  "Password and account management for bash-os.",
  "",
  "    passwd [-q] [LOGIN]",
  "        Change a password: your own, after the current one, or as root",
  "        any account's.  An account named like a subcommand below is",
  "        reached with `passwd -- LOGIN'.  A user who cannot write the",
  "        shadow file is served by `passwd serve'.",
  "    passwd -S|--status [USER | -a|--all]",
  "        Print the password state and aging fields; with -a, as root, of",
  "        every account.",
  "    passwd -l|--lock|-u|--unlock|-e|--expire|-d|--delete USER",
  "        As root, lock, unlock, expire or clear the password.  Several",
  "        may be given; they apply as -d, -u, -l, and -e sets the last",
  "        change day to 0 (otherwise today).",
  "    passwd [-n|--mindays MIN] [-x|--maxdays MAX] [-w|--warndays WARN]",
  "           [-i|--inactive INACTIVE] [-q|--quiet] USER",
  "        As root, set the shadow aging fields (-1 clears one), alone or",
  "        with -l, -u, -d or -e.  A change prints \"password changed.\"",
  "        unless -q.  USER may come before the options, unless it is one",
  "        of the subcommand words below: then use -- USER.",
  "    passwd add USER [-u UID] [-g GID] [-d HOME] [-s SHELL]",
  "    passwd add-fd USER FD [-u UID] [-g GID] [-d HOME] [-s SHELL]",
  "    passwd change [USER]",
  "    passwd set USER",
  "    passwd set-fd USER FD",
  "    passwd delete USER",
  "    passwd lock USER",
  "    passwd unlock USER",
  "    passwd list [-l]",
  "    passwd expire USER [DAYS]",
  "    passwd info USER",
  "    passwd publish-status",
  "        As root, publish each account's status and aging fields for",
  "        that account's own passwd -S and chage -l.",
  "    passwd published-status [USER]",
  "        Print the caller's own published status fields.",
  "    passwd serve",
  "        As root, serve users who change their own password, on the",
  "        socket /run/bash-os/passwd/socket, until a signal ends it.",
  "    passwd verify USER",
  "        Prompt on /dev/tty and verify USER's password.",
  "",
  "    passwd verify-fd USER FD",
  "        Read password bytes from FD and verify USER.",
  "",
  "Password bytes are handled in C-owned buffers and wiped after use.",
  (char *)NULL
};

struct builtin passwd_struct = {
  "passwd",
  passwd_builtin,
  BUILTIN_ENABLED,
  passwd_doc,
  "passwd [LOGIN] | add|change|set|delete|lock|unlock|list|expire|info|serve|verify|verify-fd ...",
  0
};
