/* SPDX-License-Identifier: MIT */
/* chsh, chfn and gpasswd for an ordinary user; a part of passwd.c.

   Both halves are here: the dialog that runs as the user, and
   bpw_account_change, which runs in `passwd serve' and decides from the
   account files alone.  The dialog makes the same checks only to say early,
   and in Debian's words, what the service would refuse.

   A request names no account.  For chsh and chfn it is the caller's own; the
   group of a gpasswd request must list the caller as an administrator in
   /etc/gshadow. */

enum { BPW_FULL, BPW_ROOM, BPW_WORK, BPW_HOME, BPW_FINGERS };
#define BPW_GECOS_MAX 80   /* of all fields together, as Debian's chfn */

static const struct { char option; const char *prompt, *name; } bpw_finger[BPW_FINGERS] = {
  { 'f', "Full Name", "name" }, { 'r', "Room Number", "room number" },
  { 'w', "Work Phone", "work phone" }, { 'h', "Home Phone", "home phone" },
};

/* A file named by the environment as the other account files are. */
static const char *
bpw_etc (const char *variable, const char *path)
{
  const char *named = getenv (variable);
  return named && *named ? named : path;
}

static int
bpw_shell_listed (const char *shell)
{
  return asv_shell_listed (bpw_etc ("SHELLS_FILE", "/etc/shells"), shell);
}

/* The fields that CHFN_RESTRICT in login.defs lets their owner change. */
static unsigned int
bpw_finger_allowed (void)
{
  char *value = asv_setting (bpw_etc ("LOGIN_DEFS", "/etc/login.defs"), "CHFN_RESTRICT");
  unsigned int allowed = 0;
  const char *letters = !value ? "" : !strcmp (value, "yes") ? "rwh" : !strcmp (value, "no") ? "frwh" : value;
  for (int i = 0; i < BPW_FINGERS; i++)
    if (strchr (letters, bpw_finger[i].option)) allowed |= 1u << i;
  free (value);
  return allowed;
}

/* -1: TEXT would break an account file or holds a character of ILLEGAL or a
   control character.  1: it holds bytes outside ASCII. */
static int
bpw_text_kind (const char *text, const char *illegal)
{
  int kind = 0;
  for (const unsigned char *p = (const unsigned char *) text; *p; p++)
    if (*p < 32 || *p == 127 || strchr (illegal, *p)) return -1;
    else if (*p > 127) kind = 1;
  return kind;
}

/* Replace field INDEX of the one entry NAME of PATH and copy every other
   byte as it is. */
static int
bpw_field_set (const char *path, const char *name, int index, const char *value)
{
  struct stat st;
  char tmp[512], *line = NULL;
  size_t cap = 0, len = strlen (name);
  ssize_t n;
  FILE *in = fopen (path, "r");
  if (!in) return -1;
  int fd = fstat (fileno (in), &st) < 0 ? -1 : bpw_temp_open (path, tmp, sizeof tmp, st.st_mode & 07777);
  FILE *out = fd < 0 ? NULL : fdopen (fd, "w");
  if (!out) { if (fd >= 0) { close (fd); unlink (tmp); } fclose (in); return -1; }
  while ((n = getline (&line, &cap, in)) >= 0)
    {
      if (strncmp (line, name, len) || line[len] != ':') { fwrite (line, 1, (size_t) n, out); continue; }
      char *at = line;
      for (int i = 0; i < index && at; i++) if ((at = strchr (at, ':'))) at++;
      if (!at) { errno = EINVAL; n = -2; break; }
      fwrite (line, 1, (size_t) (at - line), out);
      fputs (value, out);
      at += strcspn (at, ":\n");
      fwrite (at, 1, (size_t) (line + n - at), out);
    }
  int bad = n == -2 || ferror (in) || ferror (out);
  if (line) bpw_wipe (line, cap);
  free (line);
  fclose (in);
  if (fflush (out) || fsync (fd)) bad = 1;
  if (fclose (out)) bad = 1;
  if (bad || rename (tmp, path) < 0) { unlink (tmp); return -1; }
  return bpw_fsync_parent (path);
}

static int
bpw_list_has (const char *list, const char *name)
{
  size_t len = strlen (name);
  for (const char *p = list; *p; p += *p == ',')
    {
      size_t n = strcspn (p, ",");
      if (n == len && !memcmp (p, name, n)) return 1;
      p += n;
    }
  return 0;
}

/* A new list with NAME, or without it. */
static char *
bpw_list_with (const char *list, const char *name, int add)
{
  char *out = malloc (strlen (list) + strlen (name) + 2), *end = out;
  if (!out) return NULL;
  *out = '\0';
  for (const char *p = list; *p; p += *p == ',')
    {
      size_t n = strcspn (p, ",");
      if (n && !(n == strlen (name) && !memcmp (p, name, n)))
        end += sprintf (end, "%s%.*s", end == out ? "" : ",", (int) n, p);
      p += n;
    }
  if (add) sprintf (end, "%s%s", end == out ? "" : ",", name);
  return out;
}

/* Split TEXT at commas into the four fields.  What follows them, and any
   part with a `=', belongs to the administrator and goes to OTHER, which is
   as long as TEXT. */
static void
bpw_gecos_split (char *text, char *field[BPW_FINGERS], char *other)
{
  int have = 0;
  *other = '\0';
  for (char *part = strsep (&text, ","); part; part = strsep (&text, ","))
    if (have < BPW_FINGERS && !strchr (part, '=')) field[have++] = part;
    else { if (*other) strcat (other, ","); strcat (other, part); }
  while (have < BPW_FINGERS) field[have++] = (char *) "";
}

/* Put the fields chosen by the bits of FIELDS into the gecos text OLD.
   Returns an answer code; *BAD is the field that is not valid. */
static int
bpw_gecos (const char *old, char *const new[BPW_FINGERS], unsigned int fields,
           char *out, size_t outsz, unsigned int *bad)
{
  char *copy = strdup (old), *other = strdup (old), *field[BPW_FINGERS];
  int code = copy && other ? ASV_OK : ASV_FAILED;
  if (!code) bpw_gecos_split (copy, field, other);
  for (int i = 0; i < BPW_FINGERS && !code; i++)
    if (fields & 1u << i)
      {
        field[i] = new[i];
        int kind = bpw_text_kind (new[i], ":,=");
        if (kind < 0 || (kind && (i == BPW_WORK || i == BPW_HOME))) { *bad = (unsigned int) i; code = BPW_INVALID; }
      }
  if (!code && (strlen (field[0]) + strlen (field[1]) + strlen (field[2]) + strlen (field[3])
                + strlen (other) > BPW_GECOS_MAX
                || (size_t) snprintf (out, outsz, "%s,%s,%s,%s%s%s", field[0], field[1], field[2],
                                      field[3], *other ? "," : "", other) >= outsz))
    code = BPW_TOO_LONG;
  free (copy);
  free (other);
  return code;
}

typedef struct { const char *path, *name; int index; char *value; } bpw_edit;

/* Decide what the request of USER changes, if anything.  The account files
   are locked.  Values are allocated. */
static int
bpw_plan (const bpw_request *q, const char *user, bpw_edit edit[2], int *edits, unsigned int *value)
{
  const char *passwd = bpw_passwd_path (), *group = bpw_group_path (), *gshadow = bpw_gshadow_path ();
  const char *new = (const char *) q->new, *name = (const char *) q->group;
  char *line = NULL, *shadow = NULL, *field[7], *secret[4];
  int code = ASV_DENIED;
  *edits = 0;
#define EDIT(file, entry, n, text) (edit[(*edits)++] = (bpw_edit) { file, entry, n, text })
  if (q->ask == BPW_ASK_SHELL || q->ask == BPW_ASK_FINGER)
    {
      if (asv_entry (passwd, user, &line, field, 7) < 0) goto done;
      if (q->ask == BPW_ASK_SHELL)
        {
          if (!bpw_shell_listed (field[6])) goto done;   /* kept in by a restricted shell */
          code = bpw_text_kind (new, ":,=") < 0 || (*new && !bpw_shell_listed (new)) ? BPW_INVALID : ASV_OK;
          if (!code) EDIT (passwd, user, 6, strdup (new));
          goto done;
        }
      char text[sizeof q->new], out[BPW_GECOS_MAX + BPW_FINGERS + 1], *want[BPW_FINGERS], *rest = text;
      memcpy (text, new, sizeof text);
      if (!q->fields || (q->fields & ~bpw_finger_allowed ())) goto done;
      for (int i = 0; i < BPW_FINGERS; i++) if (!(want[i] = strsep (&rest, ","))) goto done;
      if (rest) goto done;
      code = bpw_gecos (field[4], want, q->fields, out, sizeof out, value);
      if (!code) EDIT (passwd, user, 4, strdup (out));
      goto done;
    }

  if (asv_entry (group, name, &line, field, 4) < 0 || asv_entry (gshadow, name, &shadow, secret, 4) < 0
      || !bpw_list_has (secret[2], user))
    goto done;
  code = ASV_OK;
  bpw_user member;
  int add = q->ask == BPW_ASK_GROUP_ADD;
  switch (q->ask)
    {
    case BPW_ASK_GROUP: break;
    case BPW_ASK_GROUP_ADD:
    case BPW_ASK_GROUP_DELETE:
      if (add && (!bpw_valid_user (new) || bpw_lookup_user (new, &member, "/bin/sh") < 0))
        code = BPW_NO_USER;
      else if (!add && !bpw_list_has (field[3], new) && !bpw_list_has (secret[3], new))
        code = BPW_NOT_MEMBER;
      else
        {
          if (bpw_list_has (field[3], new) != add) EDIT (group, name, 3, bpw_list_with (field[3], new, add));
          if (bpw_list_has (secret[3], new) != add) EDIT (gshadow, name, 3, bpw_list_with (secret[3], new, add));
        }
      break;
    default:
      {
        char phc[512] = "";
        if (q->ask == BPW_ASK_GROUP_RESTRICT) strcpy (phc, "!");
        if (q->ask == BPW_ASK_GROUP_PASSWORD && bpw_hash_secret (q->new, q->new_len, phc, sizeof phc) < 0)
          code = ASV_FAILED;
        else EDIT (gshadow, name, 1, strdup (phc));
        bpw_wipe (phc, sizeof phc);
      }
    }
#undef EDIT
done:
  free (line);
  if (shadow) for (int i = 0; i < 4; i++) bpw_wipe (secret[i], strlen (secret[i]));
  free (shadow);
  return code;
}

/* Carry out a request that the caller, USER, has been found entitled to make
   as far as the password goes.  It changes the planned fields or nothing. */
static int
bpw_account_change (const bpw_request *q, const char *user, unsigned int *value)
{
  const char *paths[] = { bpw_passwd_path (), bpw_group_path (), bpw_gshadow_path () };
  bpw_dir_locks locks = { 0 };
  bpw_edit edit[2] = { { 0 } };
  /* Here, because run_unwind_frame below still looks at both. */
  bpw_snapshot snap[2] = { { 0 } };
  bpw_unwind_snapshot cleanup = { .snap = snap };
  int edits = 0, code = ASV_FAILED;
  begin_unwind_frame ("passwd account change");
  add_unwind_protect (bpw_unlock_dirs, &locks);
  if (!bpw_lock_dirs (&locks, paths, 3)) code = bpw_plan (q, user, edit, &edits, value);
  if (!code && edits)
    {
      for (int i = 0; i < edits; i++) snap[i].path = edit[i].path;
      cleanup.count = (size_t) edits;
      cleanup.active = 1;
      add_unwind_protect (bpw_snapshot_unwind, &cleanup);
      code = ASV_FAILED;
      if (!bpw_snapshot_all (snap, (size_t) edits))
        {
          int bad = 0;
          for (int i = 0; i < edits && !bad; i++)
            {
              snap[i].touched = 1;
              bad = !edit[i].value || bpw_field_set (edit[i].path, edit[i].name, edit[i].index, edit[i].value) < 0;
            }
          if (!bpw_snapshot_finish (snap, (size_t) edits, bad) && !bad) code = ASV_OK;
        }
      cleanup.active = 0;
    }
  for (int i = 0; i < edits; i++) free (edit[i].value);
  run_unwind_frame ("passwd account change");
  if (edits && edit[0].path == paths[0]) bpw_republish ();   /* its stamp names the file */
  return code;
}

/* ---- The dialogs, run as the user ------------------------------------- */

/* One line of standard input without surrounding blanks.  Returns 0 if it was
   empty, which keeps the old value; blanks alone clear it, as in Debian. */
static int
bpw_read_answer (char *out, size_t outsz)
{
  size_t len = 0;
  int seen = 0;
  char c;
  for (;;)
    {
      ssize_t n = read (STDIN_FILENO, &c, 1);
      bpw_check_signals ();
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0 || c == '\n') break;
      seen = 1;
      if (len + 1 < outsz && (len || (c != ' ' && c != '\t'))) out[len++] = c;
    }
  while (len && (out[len - 1] == ' ' || out[len - 1] == '\t')) len--;
  out[len] = '\0';
  return seen;
}

/* Ask for the caller's password and have the service check it. */
static int
bpw_own_authenticate (bpw_request *q)
{
  unsigned char *pw = NULL;
  size_t len = 0;
  unsigned int value = 0;
  int code = ASV_DENIED;
  if (!bpw_read_login_password ("Password: ", &pw, &len))
    {
      q->current_len = (uint32_t) len;
      memcpy (q->current, pw, len);
      bpw_release_tty_password (pw);
      q->ask = BPW_ASK_CHECK;
      code = bpw_service_ask (q, &value);
    }
  switch (code)
    {
    case ASV_OK:
    case ASV_EARLY:   /* this limits only a new password */
      return 0;
    case ASV_EXPIRED:
      fputs ("Your account has expired; please contact your system administrator.\n", stderr);
      break;
    case ASV_MUST_CHANGE:
      fprintf (stderr, "You are required to change your password immediately (%s).\n",
               value ? "administrator enforced" : "password expired");
      bpw_error ("PAM: Authentication token is no longer valid; new one required");
      return -1;
    case ASV_LOCKED:
    case ASV_BUSY:
      bpw_own_message (code, value);
      return -1;
    case ASV_FAILED:
    case ASV_NO_ANSWER:
      bpw_error ("the password could not be checked");
      return -1;
    }
  bpw_error ("PAM: Authentication failure");
  return -1;
}

/* Say why the service refused a change, as far as the dialog's own checks
   have not.  Returns the exit status. */
static int
bpw_change_result (int code, unsigned int value)
{
  if (code == ASV_OK) return EXECUTION_SUCCESS;
  if (code == ASV_LOCKED || code == ASV_BUSY) bpw_own_message (code, value);
  else if (code == ASV_NO_ANSWER) bpw_error ("no answer from the password service; the change may have been made");
  else bpw_error (code == ASV_FAILED ? "the change could not be made" : "Permission denied.");
  return EXECUTION_FAILURE;
}

static int
bpw_chsh_run (const char *shell, bpw_request *q)
{
  bashos_auth_user u;
  char *line, *field[7], answer[sizeof q->new], now[256];
  unsigned int value = 0;
  if (asv_unique_uid (bpw_passwd_path (), getuid (), &u) < 0
      || asv_entry (bpw_passwd_path (), u.name, &line, field, 7) < 0)
    { bpw_error ("Cannot determine your user name."); return EXECUTION_FAILURE; }
  snprintf (now, sizeof now, "%s", field[6]);
  free (line);
  if (!bpw_shell_listed (now))
    {
      fprintf (stderr, "You may not change the shell for '%s'.\n", u.name);
      return EXECUTION_FAILURE;
    }
  if (bpw_own_authenticate (q) < 0) return EXECUTION_FAILURE;
  if (!shell)
    {
      printf ("Changing the login shell for %s\nEnter the new value, or press ENTER for the default\n"
              "\tLogin Shell [%s]: ", u.name, now);
      fflush (stdout);
      shell = bpw_read_answer (answer, sizeof answer) ? answer : now;
    }
  if (bpw_text_kind (shell, ":,=") < 0)
    { bpw_error ("Invalid entry: %s", shell); return EXECUTION_FAILURE; }
  if (*shell && (strlen (shell) >= sizeof now || !bpw_shell_listed (shell) || access (shell, X_OK) < 0))
    { bpw_error ("%s is an invalid shell", shell); return EXECUTION_FAILURE; }
  q->ask = BPW_ASK_SHELL;
  q->new_len = (uint32_t) strlen (shell);
  memcpy (q->new, shell, q->new_len);
  return bpw_change_result (bpw_service_ask (q, &value), value);
}

static int
bpw_chfn_run (char *const given[BPW_FINGERS], bpw_request *q)
{
  bashos_auth_user u;
  char *line = NULL, *field[7], *old[BPW_FINGERS], answer[BPW_FINGERS][200], other[256], out[256];
  const unsigned int allowed = bpw_finger_allowed ();
  unsigned int fields = 0, value = 0;
  char *new[BPW_FINGERS];
  int rc = EXECUTION_FAILURE;
  for (int i = 0; i < BPW_FINGERS; i++) if ((new[i] = given[i])) fields |= 1u << i;
  if (fields & ~allowed) { bpw_error ("Permission denied."); return rc; }
  if (asv_unique_uid (bpw_passwd_path (), getuid (), &u) < 0
      || asv_entry (bpw_passwd_path (), u.name, &line, field, 7) < 0)
    { bpw_error ("Cannot determine your user name."); return rc; }
  if (bpw_own_authenticate (q) < 0) goto done;
  bpw_gecos_split (field[4], old, other);
  if (!fields)
    {
      printf ("Changing the user information for %s\nEnter the new value, or press ENTER for the default\n", u.name);
      for (int i = 0; i < BPW_FINGERS; i++)
        {
          if (!(allowed & 1u << i)) { printf ("\t%s: %s\n", bpw_finger[i].prompt, old[i]); continue; }
          printf ("\t%s [%s]: ", bpw_finger[i].prompt, old[i]);
          fflush (stdout);
          if (!bpw_read_answer (answer[i], sizeof answer[i])) continue;
          new[i] = answer[i];
          fields |= 1u << i;
        }
      fflush (stdout);
      if (!fields) { rc = EXECUTION_SUCCESS; goto done; }
    }
  int code = bpw_gecos (u.gecos, new, fields, out, sizeof out, &value);
  if (code == BPW_INVALID) bpw_error ("invalid %s: '%s'", bpw_finger[value].name, new[value]);
  else if (code == BPW_TOO_LONG) bpw_error ("fields too long");
  if (code) goto done;
  for (int i = 0; i < BPW_FINGERS; i++)
    if (new[i] && bpw_text_kind (new[i], "") > 0)
      bpw_error ("%s with non-ASCII characters: '%s'", bpw_finger[i].name, new[i]);
  q->ask = BPW_ASK_FINGER;
  q->fields = fields;
#define PART(i) (new[i] ? new[i] : "")
  q->new_len = (uint32_t) snprintf ((char *) q->new, sizeof q->new, "%s,%s,%s,%s", PART (0), PART (1), PART (2), PART (3));
#undef PART
  rc = bpw_change_result (bpw_service_ask (q, &value), value);
done:
  free (line);
  return rc;
}

/* Returns 1 with the password in Q, 0 if there is none. */
static int
bpw_group_password (bpw_request *q)
{
  for (int tries = 0; tries < 3; tries++)
    {
      unsigned char *pw = NULL, *again = NULL;
      size_t len = 0, again_len = 0;
      int same = 0;
      if (bpw_read_login_password ("New Password: ", &pw, &len)) return 0;
      begin_unwind_frame ("gpasswd confirmation");
      add_unwind_protect (bpw_unwind_password, &pw);
      if (!bpw_read_login_password ("Re-enter new password: ", &again, &again_len))
        same = len == again_len && !memcmp (pw, again, len);
      int ended = !again;
      bpw_release_tty_password (again);
      if (same && len <= BPW_NEW_MAX)
        {
          q->new_len = (uint32_t) len;
          memcpy (q->new, pw, len);
        }
      run_unwind_frame ("gpasswd confirmation");
      if (ended) return 0;
      if (same && len > BPW_NEW_MAX) { bpw_error ("the password is too long"); return 0; }
      if (same) return 1;
      if (tries < 2) { puts ("They don't match; try again"); fflush (stdout); }
    }
  bpw_error ("Try again later");
  return 0;
}

static int
bpw_gpasswd_run (int ask, const char *group, const char *user, bpw_request *q)
{
  unsigned int value = 0;
  if (strlen (group) >= sizeof q->group || (user && strlen (user) >= sizeof q->new))
    { bpw_error ("Permission denied."); return EXECUTION_FAILURE; }
  strcpy ((char *) q->group, group);
  if (ask == BPW_ASK_GROUP_PASSWORD)
    {
      q->ask = BPW_ASK_GROUP;
      int code = bpw_service_ask (q, &value);
      if (code) return bpw_change_result (code, value);
      if (!isatty (STDIN_FILENO)) { bpw_error ("Not a tty"); return EXECUTION_FAILURE; }
      printf ("Changing the password for group %s\n", group);
      fflush (stdout);
      if (!bpw_group_password (q)) return EXECUTION_FAILURE;
    }
  else if (user)
    {
      q->new_len = (uint32_t) strlen (user);
      memcpy (q->new, user, q->new_len);
    }
  q->ask = (uint32_t) ask;
  int code = bpw_service_ask (q, &value);
  if (user && (code == ASV_OK || code == BPW_NOT_MEMBER))
    {
      printf (ask == BPW_ASK_GROUP_ADD ? "Adding user %s to group %s\n" : "Removing user %s from group %s\n", user, group);
      fflush (stdout);
    }
  if (code == BPW_NOT_MEMBER) bpw_error ("user '%s' is not a member of '%s'", user, group);
  else if (code == BPW_NO_USER) bpw_error ("user '%s' does not exist", user);
  else return bpw_change_result (code, value);
  return 3;
}

static void
bpw_unwind_request (void *arg)
{
  asv_unmap (arg, sizeof (bpw_request));
}

/* passwd chsh|chfn|gpasswd: what those commands do for an ordinary user.
   They have checked their options; for root they need no service. */
static int
bpw_fields_cmd (const char *name, WORD_LIST *args)
{
  static const struct { const char *word; int ask, user; } action[] = {
    { "add", BPW_ASK_GROUP_ADD, 1 }, { "delete", BPW_ASK_GROUP_DELETE, 1 },
    { "password", BPW_ASK_GROUP_PASSWORD, 0 }, { "remove", BPW_ASK_GROUP_REMOVE, 0 },
    { "restrict", BPW_ASK_GROUP_RESTRICT, 0 },
  };
  char *given[BPW_FINGERS] = { NULL }, *word[4];
  int words = 0, bad = 0, rc = EX_USAGE;
  for (WORD_LIST *l = args; l && words < 4; l = l->next) word[words++] = l->word->word;
  int ask = 0, user = 0;
  if (!strcmp (name, "chsh")) bad = words > 1;
  else if (!strcmp (name, "chfn"))
    for (WORD_LIST *l = args; l && !bad; l = l->next ? l->next->next : NULL)
      {
        int i = 0;
        while (i < BPW_FINGERS && (l->word->word[0] != bpw_finger[i].option || l->word->word[1])) i++;
        if (i == BPW_FINGERS || !l->next) bad = 1;
        else given[i] = l->next->word->word;
      }
  else
    {
      for (size_t i = 0; words && i < sizeof action / sizeof *action; i++)
        if (!strcmp (word[0], action[i].word)) { ask = action[i].ask; user = action[i].user; }
      bad = !ask || words != 2 + user;
    }
  bpw_name = name;
  if (bad) bpw_error ("usage: passwd chsh [SHELL] | chfn [f|r|w|h VALUE]... | gpasswd ACTION GROUP [USER]");
  else if (!getuid () || !geteuid ()) bpw_error ("root uses %s itself", name);
  else
    {
      bpw_request *q = asv_map (sizeof *q);
      int fd = q ? asv_connect (bpw_current_environment->socket_path) : -1;
      rc = EXECUTION_FAILURE;
      begin_unwind_frame ("passwd fields request");
      add_unwind_protect (bpw_unwind_request, q);
      /* Never ask for a password that cannot be checked. */
      if (fd < 0) bpw_error ("cannot reach the password service: %s", strerror (errno));
      else
        {
          close (fd);
          rc = *name == 'g' ? bpw_gpasswd_run (ask, word[1], user ? word[2] : NULL, q)
             : name[2] == 's' ? bpw_chsh_run (words ? word[0] : NULL, q) : bpw_chfn_run (given, q);
        }
      run_unwind_frame ("passwd fields request");
    }
  return rc;
}
