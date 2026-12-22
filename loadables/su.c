/* SPDX-License-Identifier: MIT */
/* su, runuser, newgrp and sg.

   Root's su checks nothing but the kernel authority and changes the
   credentials in a child.  Anyone else's asks the service of `su --serve',
   which checks the password.  Both, and the command line of each, are here;
   the service, its session and its client are in common/su-session.h. */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <errno.h>
#include <dirent.h>
#include <syslog.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>

#include "_bashauth_pwverify.h"
#include "_bashauth_cred_exec.h"
#include "_bashauth_passwd_lookup.h"
#include "bashcred_privdrop.h"
#include "account-service.h"
#include "child-wait.h"
#include "loadables.h"
#include "command-run.h"
#include "auth-v2-client.h"
#include "authority-route.h"
#include "bos-gnu-help.h"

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

static void
bsu_wipe (void *p, size_t n)
{
  if (p && n) crypto_wipe (p, n);
}

static int
bsu_auth_fill_token_req (struct bsu_auth_token_req *req,
                         const bashos_auth_user *u)
{
  memset (req, 0, sizeof *req);
  req->uid = (unsigned int) u->uid;
  req->gid = (unsigned int) u->gid;
  req->purpose = BSU_AUTH_TOKEN_SU;
  strncpy (req->user, u->name, sizeof req->user - 1);
  return 0;
}

static int
bsu_consume_auth_token_fd (int fd, const bashos_auth_user *u,
                           const unsigned char token[BSU_AUTH_TOKEN_BYTES])
{
  struct bsu_auth_token_req req;
  bsu_auth_fill_token_req (&req, u);
  memcpy (req.token, token, BSU_AUTH_TOKEN_BYTES);
  int rc = ioctl (fd, BSU_AUTH_IOC_CONSUME_TOKEN, &req);
  bsu_wipe (&req, sizeof req);
  return rc;
}

/* 0 if /dev/bashos-auth agrees that this process, root, becomes U. */
static int
bsu_kernel_proof (const bashos_auth_user *u)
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

static const char *
bsu_lock_dir (void)
{
  const char *d = getenv ("BPW_LOCK_DIR");
  if (!d || !*d) d = "/run/login";
  return d;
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

/* Session options from the command line. Everything here is applied only
   after authentication; nothing changes who may switch to whom. */
typedef struct {
  int login;                    /* -, -l/--login */
  int keep_env;                 /* --keep-env / --unsafe-keep-env */
  int preserve;                 /* -m/-p/--preserve-environment */
  int fast;                     /* -f/--fast */
  int pty;                      /* -P/--pty, unless -T/--no-pty follows */
  int same_session;             /* --session-command */
  int any_account;              /* --no-account-check (no effect but for root) */
  const char *cmd;              /* -c/--command/--session-command */
  const char *shell;            /* -s/--shell */
  int use_gid, use_supp;        /* -g/--group, -G/--supp-group (root only) */
  gid_t gid;
  gid_t groups[BC_PD_GROUPS_MAX];
  int ngroups;
  char *keep;                   /* -w/--whitelist-environment names */
  char **args;                  /* the words after the user name */
  uint32_t nargs;
  const char *user;             /* runuser -u: run the arguments as this user */
} bsu_opts;

static const char *bsu_name = "su";     /* or "runuser", for root only and without a check */

#include "su-session.h"

/* What the kernel authority has to say when root starts a program as P.  uid 0
   has no password to verify, but on the versioned route a committed consumer
   still requires a genuine authority: a name that fails the checking opener
   stops the transition.  The legacy mint is never attempted there. */
static int
bsu_permit (const ses_plan *p)
{
  if (!bashos_route_present (BASHOS_ROUTE_IDENTITY_NODE)) return bsu_kernel_proof (&p->user);
  int authority = bashos_v2_open (0);
  if (authority < 0)
    {
      builtin_error ("versioned authority: %s", bashos_route_strerror (errno));
      return -1;
    }
  close (authority);
  return 0;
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
  if (ses_group (name, gid, NULL) < 0)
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
  char *both;
  if (asprintf (&both, "%s,%s", o->keep ? o->keep : "", list) < 0)
    { builtin_error ("%s", strerror (errno)); return EXECUTION_FAILURE; }
  free (o->keep);
  o->keep = both;
  return 0;
}

enum {
  BSU_O_LOGIN, BSU_O_NOLOGIN, BSU_O_KEEP, BSU_O_PRESERVE, BSU_O_FAST,
  BSU_O_PTY, BSU_O_NO_PTY, BSU_O_ANY, BSU_O_HELP, BSU_O_VERSION,
  BSU_O_COMMAND, BSU_O_SESSION, BSU_O_SHELL, BSU_O_GROUP, BSU_O_SUPP, BSU_O_WHITELIST,  /* take a value */
  BSU_O_USER
};

static const struct { const char *name; int id; int arg; } bsu_long_opts[] = {
  { "login", BSU_O_LOGIN, 0 },
  { "no-login", BSU_O_NOLOGIN, 0 },
  { "keep-env", BSU_O_KEEP, 0 },
  { "unsafe-keep-env", BSU_O_KEEP, 0 },
  { "preserve-environment", BSU_O_PRESERVE, 0 },
  { "fast", BSU_O_FAST, 0 },
  { "pty", BSU_O_PTY, 0 },
  { "no-pty", BSU_O_NO_PTY, 0 },
  { "no-account-check", BSU_O_ANY, 0 },
  { "help", BSU_O_HELP, 0 },
  { "version", BSU_O_VERSION, 0 },
  { "command", BSU_O_COMMAND, 1 },
  { "session-command", BSU_O_SESSION, 1 },
  { "shell", BSU_O_SHELL, 1 },
  { "group", BSU_O_GROUP, 1 },
  { "supp-group", BSU_O_SUPP, 1 },
  { "whitelist-environment", BSU_O_WHITELIST, 1 },
  { "user", BSU_O_USER, 1 },    /* the last one: runuser's only */
};
#define BSU_N_LONG (sizeof bsu_long_opts / sizeof bsu_long_opts[0] - !bsu_is_runuser ())

static int bsu_is_runuser (void) { return *bsu_name == 'r'; }

/* Returns 0 to continue, -1 for --help, -2 for --version, or an exit status. */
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
    case BSU_O_NO_PTY: o->pty = 0; return 0;
    case BSU_O_ANY: o->any_account = 1; return 0;
    case BSU_O_HELP: return -1;
    case BSU_O_VERSION: return -2;
    case BSU_O_COMMAND: o->cmd = arg; o->same_session = 0; return 0;
    case BSU_O_SESSION: o->cmd = arg; o->same_session = 1; return 0;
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
    case BSU_O_USER: o->user = arg; return 0;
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
  fprintf (stderr, "Try '%s --help' for more information.\n", bsu_name);
  return EXECUTION_FAILURE;
}

/* getopt_long-style parsing of util-linux su's options: bundled short
   flags (-lm), attached or separate arguments (-sSHELL, -s SHELL,
   --shell=SHELL, --shell SHELL), and unambiguous long-option prefixes.
   Options may follow the user name, and the words after it that are not
   options go to the shell. Sets *target. Returns 0, -1 for --help, -2 for
   --version, or an exit status. */
static int
bsu_parse (WORD_LIST *list, bsu_opts *o, const char **target)
{
  int operands = 0, target_set = 0, ended = 0;
  uint32_t words = 0;
  for (WORD_LIST *p = list; p; p = p->next) words++;
  o->args = calloc (2 * (size_t) words + 2, sizeof *o->args);
  char **all = o->args ? o->args + words + 1 : NULL;    /* with the user's name */
  uint32_t nall = 0;
  if (!o->args) { builtin_error ("%s", strerror (errno)); return EXECUTION_FAILURE; }
  for (WORD_LIST *p = list; p; p = p->next)
    {
      char *w = p->word->word;
      int rc;
      if (ended || w[0] != '-' || !w[1])
        {
          all[nall++] = w;
          if (!operands++ && !strcmp (w, "-")) o->login = 1;
          else if (!target_set) { *target = w; target_set = 1; }
          else o->args[o->nargs++] = w;
        }
      else if (strcmp (w, "--") == 0)
        ended = 1;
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
      else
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
                case 'T': id = BSU_O_NO_PTY; break;
                case 'V': id = BSU_O_VERSION; break;
                case 'h': id = BSU_O_HELP; break;
                case 'c': id = BSU_O_COMMAND; break;
                case 's': id = BSU_O_SHELL; break;
                case 'g': id = BSU_O_GROUP; break;
                case 'G': id = BSU_O_SUPP; break;
                case 'w': id = BSU_O_WHITELIST; break;
                case 'u':
                  if (!bsu_is_runuser ()) return bsu_usage ("invalid option -- '%c'", *c);
                  id = BSU_O_USER;
                  break;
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
    }
  if (o->user)
    {
      if (o->shell || o->fast || o->cmd || o->login)
        {
          builtin_error ("options --{shell,fast,command,session-command,login} and --user are mutually exclusive");
          return EXECUTION_FAILURE;
        }
      if (!nall)
        { builtin_error ("no command was specified"); return EXECUTION_FAILURE; }
      memcpy (o->args, all, nall * sizeof *all);
      o->nargs = nall;
      *target = o->user;
    }
  return 0;
}

/* Root's su without a session of its own: a child takes the credentials of
   PLAN and becomes the shell, on the same terminal.  Never return into the
   calling shell with altered IDs. */
static int
bsu_direct (const ses_plan *plan, const ses_wish *w)
{
  bos_child_wait waiting;
  if (bos_child_wait_begin (&waiting) < 0)
    { builtin_error ("child wait: %s", strerror (errno)); return EXECUTION_FAILURE; }
  pid_t pid = fork ();
  if (pid == 0)
    {
      char err[BC_PD_ERR_MAX];
      ses_start s;
      if (bsu_permit (plan) < 0) _exit (EXECUTION_FAILURE);
      if (bc_privdrop_to_user (plan->user.uid, plan->gid, plan->groups, plan->ngroups, err, sizeof err) < 0)
        { builtin_error ("privdrop: %s", err); _exit (EXECUTION_FAILURE); }
      char *strings = ses_pack (w, &s);
      if (!strings) _exit (EXECUTION_FAILURE);
      ses_exec (plan, &s, strings, -1);
    }
  int status = 0, rc = EXECUTION_FAILURE;
  pid_t got = pid;
  if (pid < 0) builtin_error ("fork: %s", strerror (errno));
  else
    while ((got = waitpid (pid, &status, WUNTRACED)) < 0 ? errno == EINTR : WIFSTOPPED (status))
      if (got > 0)   /* the caller's shell sees only this process stop */
        {
          kill (getpid (), SIGSTOP);
          kill (pid, SIGCONT);
        }
  if (pid > 0 && got < 0) builtin_error ("waitpid: %s", strerror (errno));
  else if (pid > 0) rc = ses_status (w, status);
  bos_child_wait_end (&waiting);
  return rc;
}

/* Root needs no password, but as on Debian the account must be in use. */
static int
bsu_account_ok (const ses_plan *plan, const ses_wish *wish)
{
  int days = -1, fd = open (bsu_shadow_path (), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return 1;
  int state = asv_shadow (fd, plan->user.name, NULL, 0, &days);
  close (fd);
  if (state == ASV_EXPIRED || state == ASV_MUST_CHANGE)
    {
      ses_refused (wish, (asv_reply) { (uint32_t) state, days == 1 });
      return 0;
    }
  ses_warn (days);
  return 1;
}

static int
su_run (bsu_opts *o, const char *target)
{
  const int root = getuid () == 0;
  /* util-linux refuses -g/-G for a caller other than root before anything
     else happens; the refusal never reaches authentication. */
  if ((o->use_gid || o->use_supp) && !root)
    { builtin_error ("only root can specify alternative groups"); return EXECUTION_FAILURE; }
  if (o->preserve && o->login)
    builtin_error ("ignoring --preserve-environment, it's mutually exclusive with --login");

  ses_plan plan = { .kind = SES_SU, .by_root = 1, .runuser = bsu_is_runuser (), .program = bsu_name };
  errno = 0;
  int found = bashos_lookup_user (target, &plan.user);
  if (found == -2)
    { builtin_error ("cannot read passwd database: %s", strerror (errno)); return EXECUTION_FAILURE; }
  if (found < 0)
    {
      builtin_error ("user %s does not exist or the user entry does not contain all the required fields", target);
      return EXECUTION_FAILURE;
    }
  ses_wish wish = {
    .program = bsu_name, .kind = SES_SU, .shell = o->shell, .command = o->cmd, .keep = o->keep,
    .args = o->args, .argc = o->nargs,
    .flags = (o->login ? SES_LOGIN : 0) | (o->fast ? SES_FAST : 0)
             | ((o->login ? o->keep_env : o->preserve) ? SES_PRESERVE : 0)
             | (o->pty ? SES_PTY_ALL : 0) | (o->user ? SES_PROGRAM : 0),
  };
  if (!root && bsu_is_runuser ())
    { builtin_error ("may not be used by non-root users"); return EXECUTION_FAILURE; }
  if (!root)
    {
      if (!o->pty) wish.flags |= ses_wants_pty (SES_SU, o->cmd != NULL, o->same_session);
      return ses_client (plan.user.name, &wish);
    }

  if (!o->any_account && !bsu_is_runuser () && !bsu_account_ok (&plan, &wish)) return EXECUTION_FAILURE;
  if (ses_user_groups (&plan) < 0)
    { builtin_error ("%s", strerror (errno)); return EXECUTION_FAILURE; }
  if (o->use_gid || o->use_supp)
    {
      /* -g/-G, as util-linux: the named groups replace the supplementary
         list and -g (else the first -G) is the primary group. */
      memcpy (plan.groups, o->groups, (size_t) o->ngroups * sizeof plan.groups[0]);
      plan.ngroups = o->ngroups;
      plan.gid = o->use_gid ? o->gid : o->groups[0];
    }
  /* A shell keeps the terminal of root's own session; a single command gets
     a session without one, or with its own for -P. */
  int rc = o->pty || (o->cmd && !o->same_session) ? ses_local (&plan, &wish, bsu_permit)
                                                        : bsu_direct (&plan, &wish);
  free (plan.groups);
  return rc;
}

/* su --newgrp and su --sg: what newgrp and sg do. The new shell replaces this
   process if no other gid is needed or root asks; otherwise the service
   starts it. */
static int
bsu_newgrp (const char *name, WORD_LIST *list)
{
  const char *group = NULL, *command = NULL, *bad = NULL;
  int operands = 0, ended = 0;
  for (; list; list = list->next)
    {
      const char *w = list->word->word;
      if (ended || w[0] != '-' || !w[1])
        {
          if (!operands++) group = w;
          else if (operands == 2 && !command) command = w;
        }
      else if (!strcmp (w, "--")) ended = 1;
      else if (!strcmp (w, "-h") || !strcmp (w, "--help"))
        {
          printf ("\nUsage:\n %s <group> [[-c] <command>]\n\n"
                  "Start a shell, or one command, whose group is <group>.\n\nOptions:\n"
                  " -c, --command <command>  run <command> with the shell\n"
                  " -h, --help               print this text\n"
                  " -V, --version            print the version\n", name);
          return EXECUTION_SUCCESS;
        }
      else if (!strcmp (w, "-V") || !strcmp (w, "--version"))
        { printf ("%s (bash-os)\n", name); return EXECUTION_SUCCESS; }
      else if (!strncmp (w, "-c", 2) || !strncmp (w, "--command", 9))
        {
          const char *value = w[1] == 'c' ? (w[2] ? w + 2 : NULL) : w[9] == '=' ? w + 10 : NULL;
          if (w[1] == '-' && w[9] && !value) { bad = w; break; }
          if (!value && list->next) { list = list->next; value = list->word->word; }
          if (!value)
            {
              fprintf (stderr, w[1] == 'c' ? "%s: option requires an argument -- 'c'\n"
                                           : "%s: option '--command' requires an argument\n", name);
              fprintf (stderr, "Try '%s --help' for more information.\n", name);
              return EXECUTION_FAILURE;
            }
          command = value;
        }
      else { bad = w; break; }
    }
  if (bad)
    {
      if (bad[1] == '-') fprintf (stderr, "%s: unrecognized option '%s'\n", name, bad);
      else fprintf (stderr, "%s: invalid option -- '%c'\n", name, bad[1]);
      fprintf (stderr, "Try '%s --help' for more information.\n", name);
      return EXECUTION_FAILURE;
    }

  ses_plan plan = { .kind = SES_NEWGRP, .program = name };
  if (asv_unique_uid (bsu_passwd_path (), getuid (), &plan.user) < 0
      && (getuid () || bashos_lookup_user ("root", &plan.user) < 0))
    { fprintf (stderr, "%s: who are you?\n", name); return EXECUTION_FAILURE; }
  plan.gid = plan.user.gid;
  if (group)
    {
      if (ses_group (group, &plan.gid, NULL) < 0)
        { fprintf (stderr, "%s: no such group\n", name); return EXECUTION_FAILURE; }
    }
  ses_wish wish = {
    .program = name, .kind = SES_NEWGRP, .command = command,
    .flags = ses_wants_pty (SES_NEWGRP, command != NULL, 1),
  };
  if (getuid () != 0 && plan.gid != getegid ()) return ses_client (group ? group : "", &wish);
  ses_start s;
  char *strings = ses_pack (&wish, &s);
  if (!strings) return EXECUTION_FAILURE;
  if (plan.gid != getegid () && setgid (plan.gid) < 0)
    { fprintf (stderr, "%s: %s\n", name, strerror (errno)); return EXECUTION_FAILURE; }
  fflush (NULL);
  ses_exec (&plan, &s, strings, -1);
}

extern char *su_doc[];

static int
su_main (WORD_LIST *list)
{
  const char *target = "root";
  const char *first = list ? list->word->word : "";
  if (bsu_is_runuser ()) first = "";
  if (!strcmp (first, "--serve") && !list->next) return ses_serve_cmd ();
  if (!strcmp (first, "--newgrp") || !strcmp (first, "--sg")) return bsu_newgrp (first + 2, list->next);
  bsu_opts *o = calloc (1, sizeof *o);
  if (!o) { builtin_error ("%s", strerror (errno)); return EXECUTION_FAILURE; }
  int rc = bsu_parse (list, o, &target);
  if (rc == -1 && !(bsu_is_runuser () && bos_gnu_help (bsu_name)))
    for (char *const *d = bsu_is_runuser () ? current_builtin->long_doc : su_doc; *d; d++) puts (*d);
  if (rc == -2) puts (bsu_is_runuser () ? "runuser from util-linux 2.41 (bash-os)" : "su (bash-os)");
  if (rc < 0) rc = EXECUTION_SUCCESS;
  else if (!rc) rc = su_run (o, target);
  free (o->keep);
  free (o->args);
  free (o);
  return rc;
}

static int
bsu_run (WORD_LIST *list, const char *name)
{
  clearerr (stdout);
  int rc;
  bsu_name = name;
  /* At an interactive prompt su is a job of its own, so that it can be
     stopped and resumed, and the shell never stands for another user. */
  if (interactive_shell && job_control)
    {
      pid_t pid = make_child (savestring (the_printed_command_except_trap ? the_printed_command_except_trap : name), 0);
      if (pid) { stop_pipeline (0, NULL); return wait_for (pid, 0); }
      bos_prepare_child ();
      rc = su_main (list);
      _exit (fflush (stdout) == EOF || ferror (stdout) ? EXECUTION_FAILURE : rc);
    }
  rc = su_main (list);
  return !rc && (fflush (stdout) == EOF || ferror (stdout)) ? EXECUTION_FAILURE : rc;
}

int su_builtin (WORD_LIST *list) { return bsu_run (list, "su"); }
int bsu_runuser (WORD_LIST *list) { return bsu_run (list, "runuser"); }

char *su_doc[] = {
  "Start a shell, or one command, as another user.",
  "",
  "    su [options] [-] [USER [ARGUMENT...]]",
  "",
  "USER is root if not given.  A user other than root gives USER's password.",
  "The ARGUMENTs go to the shell.",
  "",
  "    -, -l, --login         start a login shell in USER's home directory,",
  "                           with a new environment",
  "    -c, --command CMD      pass CMD to the shell with -c, in a session of",
  "                           its own without a terminal",
  "    --session-command CMD  the same, but keep the terminal",
  "    -m, -p, --preserve-environment",
  "                           keep HOME, SHELL, USER and LOGNAME too",
  "    -w, --whitelist-environment LIST",
  "                           with --login, keep these variables as well",
  "    --keep-env             with --login, keep the environment",
  "    -s, --shell SHELL      run SHELL; for a caller other than root only",
  "                           when USER's shell is in /etc/shells",
  "    -f, --fast             pass -f to the shell",
  "    -P, --pty              give the program a new terminal",
  "    -T, --no-pty           undo -P",
  "    -g, --group GROUP      primary group (root only)",
  "    -G, --supp-group GROUP supplementary group (root only); the first",
  "                           is the primary group when -g is not given",
  "    --no-account-check     as root, also for an expired account, as runuser",
  "    -h, --help             print this text",
  "    -V, --version          print the version",
  "",
  "    su --newgrp [GROUP [[-c] CMD]]",
  "    su --sg [GROUP [[-c] CMD]]",
  "        What newgrp(1) and sg(1) do: the same for the caller's own account",
  "        with another group, whose password is needed only by those who are",
  "        not members.",
  "    su --serve",
  "        As root, start these programs for other users, on the socket",
  "        /run/bash-os/su/socket, until a signal ends it.",
  "",
  "Nothing is setuid: except for root, su asks the service of `su --serve',",
  "which checks the password and starts the program.  A locked or empty",
  "password is never accepted.  As root, su needs no service, but drops its",
  "rights only after the kernel authority, /dev/bashos-auth-v2 or",
  "/dev/bashos-auth, has agreed.",
  (char *) NULL
};

struct builtin su_struct = {
  "su",
  su_builtin,
  BUILTIN_ENABLED,
  su_doc,
  "su [options] [-] [USER [ARGUMENT...]]",
  0
};
