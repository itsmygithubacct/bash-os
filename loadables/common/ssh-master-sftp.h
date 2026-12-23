/* SPDX-License-Identifier: MIT */
/* `ssh sftp -S PATH put|get': SFTP version 3 (draft-ietf-secsh-filexfer-02)
   for one file, spoken here through a channel of the master. The master only
   moves the bytes, as those of any command, and waits for no client. Only for
   ssh.c. */
#ifndef BASHOS_SSH_MASTER_SFTP_H
#define BASHOS_SSH_MASTER_SFTP_H

enum { MS_INIT = 1, MS_VERSION, MS_OPEN, MS_CLOSE, MS_READ, MS_WRITE,
       MS_FSTAT = 8, MS_FSETSTAT = 10, MS_STAT = 17, MS_STATUS = 101, MS_HANDLE, MS_DATA, MS_ATTRS = 105 };
enum { MS_FOR_READ = 1, MS_FOR_WRITE = 2, MS_CREATE = 8, MS_HAS_SIZE = 1, MS_HAS_OWNER = 2, MS_HAS_MODE = 4, MS_HAS_TIMES = 8 };
enum { MS_PIECE = 32768, MS_AT_ONCE = 16, MS_MOST = 256 * 1024 };

typedef struct {
  int fd;                       /* the master */
  const char *what;             /* "sftp put" or "sftp get", for messages */
  blob in;                      /* from the server, not looked at yet */
  size_t at;
  uint32_t id;
  char handle[256];
  uint32_t handle_n;
  int said;                     /* the error is told */
} ms_talk;

static int ms_fail (ms_talk *t, const char *name, const char *why)
{
  if (!t->said && !bssh_interrupted ())
    builtin_error ("%s: %s%s%s", t->what, name, *name ? ": " : "", why);
  t->said = 1;
  return -1;
}

static void ms_number (blob *b, uint64_t v, int width, int *bad)
{
  unsigned char d[8];
  for (int i = 0; i < width; i++)
    d[i] = (unsigned char) (v >> 8 * (width - 1 - i));
  *bad |= blob_append (b, d, (size_t) width) < 0;
}

static void ms_data (blob *b, const void *p, size_t n, int *bad)
{
  ms_number (b, n, 4, bad);
  *bad |= n && blob_append (b, p, n) < 0;
}

static uint64_t ms_read_number (const char *p, int width)
{
  uint64_t v = 0;
  while (width--) v = v << 8 | (unsigned char) *p++;
  return v;
}

/* Send a request of TYPE with BODY, and free that. */
static int ms_send (ms_talk *t, int type, uint32_t id, blob *body, int bad)
{
  blob b = { 0 };
  unsigned char kind = (unsigned char) type;
  ms_number (&b, 1 + 4 + body->n, 4, &bad);
  bad |= blob_append (&b, &kind, 1) < 0;
  ms_number (&b, id, 4, &bad);
  bad |= body->n && blob_append (&b, body->p, body->n) < 0;
  free (body->p);
  memset (body, 0, sizeof *body);
  if (bad)
    ms_fail (t, "", strerror (ENOMEM));
  else if (bssh_ctl_write_frame (t->fd, BSSH_CTL_DATA_IN, b.p, (uint32_t) b.n) < 0)
    bad = ms_fail (t, "", "the connection is lost");
  free (b.p);
  return bad ? -1 : 0;
}

/* The next N bytes of the server, which stay until the next call. */
static const char *ms_take (ms_talk *t, size_t n)
{
  if (t->at)
    {
      memmove (t->in.p, t->in.p + t->at, t->in.n - t->at);
      t->in.n -= t->at;
      t->at = 0;
    }
  while (t->in.n < n)
    {
      unsigned char op;
      char *pl;
      uint32_t len;
      int bad = 0;
      if (bssh_ctl_read_frame (t->fd, &op, &pl, &len) < 0)
        {
          ms_fail (t, "", "the connection is lost");
          return NULL;
        }
      if (op == BSSH_CTL_DATA_OUT)
        bad = len && blob_append (&t->in, pl, len) < 0 ? ms_fail (t, "", strerror (ENOMEM)) : 0;
      else if (op == BSSH_CTL_DATA_ERR)
        write_all (STDERR_FILENO, pl ? pl : "", len);
      else
        bad = ms_fail (t, "", op == BSSH_CTL_ERR && pl ? pl : "the server has ended");
      free (pl);
      if (bad) return NULL;
    }
  t->at = n;
  return t->in.p;
}

/* The next answer: its TYPE and, of *N bytes, what follows it. */
static const char *ms_answer (ms_talk *t, int *type, size_t *n)
{
  const char *p = ms_take (t, 4);
  if (!p) return NULL;
  *n = (size_t) ms_read_number (p, 4);
  if (*n < 5 || *n > MS_MOST)
    {
      ms_fail (t, "", "a message that makes no sense");
      return NULL;
    }
  if (!(p = ms_take (t, *n))) return NULL;
  *type = (unsigned char) *p;
  *n -= 1;
  return p + 1;
}

/* Of an answer after its type: the status in it, 0 for success, 1 for the end
   of the file, or -1 with a message about NAME. */
static int ms_status (ms_talk *t, int type, const char *p, size_t n, const char *name)
{
  static const char *const why[] = { "", "", "No such file or directory", "Permission denied", "Failure",
    "Bad message", "No connection", "Connection lost", "Operation unsupported" };
  if (type != MS_STATUS || n < 8)
    return ms_fail (t, name, "an answer that makes no sense");
  uint32_t code = (uint32_t) ms_read_number (p + 4, 4);
  if (code < 2) return (int) code;
  return ms_fail (t, name, code < sizeof why / sizeof *why ? why[code] : "Failure");
}

static int ms_close (ms_talk *t, const char *name)
{
  blob b = { 0 };
  int bad = 0, type;
  size_t n;
  const char *p;
  ms_data (&b, t->handle, t->handle_n, &bad);
  if (ms_send (t, MS_CLOSE, t->id++, &b, bad) < 0 || !(p = ms_answer (t, &type, &n)))
    return -1;
  return ms_status (t, type, p, n, name) ? -1 : 0;
}

static int ms_begin (ms_talk *t, const char *path)
{
  static const char hello[] = { 0, 0, 0, 5, MS_INIT, 0, 0, 0, 3 };
  int type;
  size_t n;
  const char *p;
  t->fd = libssh_connect_unix (path);
  if (t->fd < 0)
    {
      builtin_error ("sftp: no ControlMaster at %s: %s", path, strerror (errno));
      return -1;
    }
  if (bssh_ctl_write_frame (t->fd, BSSH_CTL_SUBSYSTEM, "sftp", 4) < 0
      || bssh_mux_expect_ok (t->fd, t->what) < 0)
    return -1;
  if (bssh_ctl_write_frame (t->fd, BSSH_CTL_DATA_IN, hello, sizeof hello) < 0)
    return ms_fail (t, "", "the connection is lost");
  if (!(p = ms_answer (t, &type, &n))) return -1;
  if (type != MS_VERSION || ms_read_number (p, 4) < 3)
    return ms_fail (t, "", "the server does not know version 3");
  return 0;
}

/* The answer to the request ID; those to requests before a copy broke off
   are passed over. */
static const char *ms_answer_to (ms_talk *t, uint32_t id, int *type, size_t *n)
{
  const char *p;
  while ((p = ms_answer (t, type, n)) && (uint32_t) ms_read_number (p, 4) != id)
    ;
  return p;
}

/* What is known of a file, by its name (MS_STAT) or the handle (MS_FSTAT).
   1 when there is none, -1 when the connection is no good. */
static int ms_look (ms_talk *t, int by, const char *name, struct ce_side *f)
{
  blob b = { 0 };
  int bad = 0, type;
  uint32_t id = t->id++;
  size_t n;
  const char *p;
  memset (f, 0, sizeof *f);
  if (by == MS_STAT) ms_data (&b, name, strlen (name), &bad);
  else ms_data (&b, t->handle, t->handle_n, &bad);
  if (ms_send (t, by, id, &b, bad) < 0 || !(p = ms_answer_to (t, id, &type, &n)))
    return -1;
  if (type == MS_STATUS && n >= 8 && ms_read_number (p + 4, 4) == 2) return 1;
  if (type != MS_ATTRS || n < 8) return 0;
  uint32_t has = (uint32_t) ms_read_number (p + 4, 4);
  size_t times = 8 + (has & MS_HAS_SIZE ? 8 : 0) + (has & MS_HAS_OWNER ? 8 : 0) + (has & MS_HAS_MODE ? 4 : 0);
  if ((f->has_size = has & MS_HAS_SIZE && n >= 16)) f->size = ms_read_number (p + 8, 8);
  if ((f->has_time = has & MS_HAS_TIMES && n >= times + 8)) f->time = (int64_t) ms_read_number (p + times + 4, 4);
  return 0;
}

static int ms_open (ms_talk *t, const char *remote, unsigned flags, unsigned mode)
{
  blob b = { 0 };
  int bad = 0, type;
  size_t n;
  const char *p;
  ms_data (&b, remote, strlen (remote), &bad);
  ms_number (&b, flags, 4, &bad);
  ms_number (&b, flags & MS_CREATE ? MS_HAS_MODE : 0, 4, &bad);
  if (flags & MS_CREATE) ms_number (&b, mode, 4, &bad);
  if (ms_send (t, MS_OPEN, t->id++, &b, bad) < 0 || !(p = ms_answer (t, &type, &n)))
    return -1;
  if (type != MS_HANDLE)
    return ms_status (t, type, p, n, remote) < 0 ? -1 : ms_fail (t, remote, "no handle");
  t->handle_n = n < 8 ? UINT32_MAX : (uint32_t) ms_read_number (p + 4, 4);
  if (t->handle_n > sizeof t->handle || t->handle_n > n - 8)
    return ms_fail (t, remote, "a handle that makes no sense");
  memcpy (t->handle, p + 8, t->handle_n);
  return 0;
}

/* The file has SIZE bytes from now on. */
static int ms_cut (ms_talk *t, const char *name, uint64_t size)
{
  blob b = { 0 };
  int bad = 0, type;
  uint32_t id = t->id++;
  size_t n;
  const char *p;
  ms_data (&b, t->handle, t->handle_n, &bad);
  ms_number (&b, MS_HAS_SIZE, 4, &bad);
  ms_number (&b, size, 8, &bad);
  if (ms_send (t, MS_FSETSTAT, id, &b, bad) < 0 || !(p = ms_answer_to (t, id, &type, &n)))
    return -1;
  return ms_status (t, type, p, n, name) ? -1 : 0;
}

static void ms_end (ms_talk *t)
{
  if (t->fd >= 0) close (t->fd);
  free (t->in.p);
}

static int bssh_mux_sftp_put (const char *path, const char *local,
                              const char *remote, unsigned int mode)
{
  ms_talk t = { .fd = -1, .what = "sftp put" };
  char buf[MS_PIECE];
  uint32_t sent[MS_AT_ONCE] = { 0 };
  uint64_t at = 0, sure = 0;            /* sent, and what the server has of it */
  int waiting = 0, rc = 0, open_there = 0, had = 0, type;
  enum ce_end last = CE_KEEP;
  struct ce_side there;
  int lfd = open (local, O_RDONLY | O_CLOEXEC);
  if (lfd < 0)
    {
      builtin_error ("sftp put: %s: %s", local, strerror (errno));
      return -1;
    }
  /* Only a file that can be read replaces the one there. */
  ssize_t r = bssh_first_read (lfd, buf, sizeof buf);
  if (r < 0)
    rc = ms_fail (&t, local, strerror (errno));
  else if (ms_begin (&t, path) < 0 || (had = ms_look (&t, MS_STAT, remote, &there)) < 0
           || ms_open (&t, remote, MS_FOR_WRITE | MS_CREATE, mode) < 0)
    rc = -1;
  else
    {
      open_there = 1;
      had = !had && !(there.has_size && !there.size);
    }
  for (int round = 0; open_there; round++)
    {
      uint64_t before = at;
      int end = 0, stopped = 0;
      while (rc == 0 && (!end || waiting))
        {
          if (!stopped && bssh_copy_stopped ())
            end = stopped = 1;          /* the answers under way still come */
          else if (!end && waiting < MS_AT_ONCE)
            {
              if (round || at) r = read (lfd, buf, sizeof buf);
              if (r < 0 && errno == EINTR) continue;
              if (r < 0)
                rc = ms_fail (&t, local, strerror (errno));
              end = r <= 0;
              if (r > 0)
                {
                  blob b = { 0 };
                  int bad = 0;
                  ms_data (&b, t.handle, t.handle_n, &bad);
                  ms_number (&b, at, 8, &bad);
                  ms_data (&b, buf, (size_t) r, &bad);
                  sent[t.id % MS_AT_ONCE] = (uint32_t) r;
                  rc = ms_send (&t, MS_WRITE, t.id++, &b, bad);
                  at += (uint64_t) r;
                  waiting++;
                }
            }
          else
            {
              size_t n;
              const char *p = ms_answer (&t, &type, &n);
              waiting--;
              if (!p || ms_status (&t, type, p, n, remote)) rc = ms_fail (&t, remote, "Failure");
              else sure += sent[ms_read_number (p, 4) % MS_AT_ONCE];
            }
        }
      if (stopped) rc = -1;
      if (!had) break;
      ms_look (&t, MS_FSTAT, remote, &there);
      struct ce_side here = bssh_side_here (lfd);
      last = ce_decide (rc == 0, sure, round, at > before, &there, &here);
      if (last != CE_MORE) break;
    }
  if (last == CE_CUT && ms_cut (&t, remote, sure) < 0)
    rc = -1, last = CE_MIXED;
  if (last == CE_MIXED) bssh_copy_mixed (t.what, remote);
  if (rc == 0) rc = ms_close (&t, remote);
  ms_end (&t);
  close (lfd);
  return rc;
}

/* What was asked of the file, in its order; answers may come in another. */
typedef struct { uint32_t id, want; uint64_t at; char *p; size_t n; int here, last; } ms_piece;

static int ms_ask (ms_talk *t, ms_piece *q)
{
  blob b = { 0 };
  int bad = 0;
  q->id = t->id++;
  ms_data (&b, t->handle, t->handle_n, &bad);
  ms_number (&b, q->at, 8, &bad);
  ms_number (&b, q->want, 4, &bad);
  return ms_send (t, MS_READ, q->id, &b, bad);
}

static int bssh_mux_sftp_get (const char *path, const char *remote,
                              const char *local)
{
  ms_talk t = { .fd = -1, .what = "sftp get" };
  ms_piece q[MS_AT_ONCE] = { { 0 } };
  unsigned first = 0, asked = 0;        /* the oldest one, and how many */
  uint64_t at = 0;
  bssh_target to = { .fd = -1 };
  int end = 0, type;
  enum ce_end last = CE_KEEP;
  int rc = ms_begin (&t, path) < 0 || ms_open (&t, remote, MS_FOR_READ, 0) < 0 ? -1 : 0;
  for (int round = 0; rc == 0; round++)
    {
      uint64_t before = to.n;
      while (rc == 0 && (!end || asked))
        {
          ms_piece *head = &q[first % MS_AT_ONCE], *one = NULL;
          size_t n;
          const char *p;
          if (bssh_copy_stopped ())
            rc = -1;
          else if (asked && head->here)
            {
              if (!end && head->n && bssh_target_write (&to, local, head->p, head->n) < 0)
                rc = ms_fail (&t, local, strerror (errno));
              end |= head->last;
              free (head->p);
              head->p = NULL;
              head->here = 0;
              if (!end && head->n < head->want)     /* less than asked: the rest first */
                {
                  head->at += head->n;
                  head->want -= (uint32_t) head->n;
                  if (rc == 0) rc = ms_ask (&t, head);
                }
              else
                first++, asked--;
            }
          else if (!end && asked < MS_AT_ONCE)
            {
              one = &q[(first + asked++) % MS_AT_ONCE];
              *one = (ms_piece) { .want = MS_PIECE, .at = at };
              at += MS_PIECE;
              rc = ms_ask (&t, one);
            }
          else if (!(p = ms_answer (&t, &type, &n)))
            rc = -1;
          else
            {
              uint32_t id = (uint32_t) ms_read_number (p, 4);
              for (unsigned i = 0; i < asked && !one; i++)
                if (q[(first + i) % MS_AT_ONCE].id == id && !q[(first + i) % MS_AT_ONCE].here)
                  one = &q[(first + i) % MS_AT_ONCE];
              if (!one)
                rc = ms_fail (&t, remote, "an answer that nobody asked for");
              else if (type == MS_DATA)
                {
                  one->n = n < 8 ? 0 : (size_t) ms_read_number (p + 4, 4);
                  if (!one->n || one->n > n - 8 || one->n > one->want)
                    rc = ms_fail (&t, remote, "an answer that makes no sense");
                  else if (!(one->p = malloc (one->n)))
                    rc = ms_fail (&t, remote, strerror (ENOMEM));
                  else
                    memcpy (one->p, p + 8, one->n);
                }
              else
                {
                  int status = ms_status (&t, type, p, n, remote);
                  one->n = 0;
                  one->last = 1;
                  if (status < 0) rc = -1;
                  else if (!status) rc = ms_fail (&t, remote, "an answer that makes no sense");
                }
              if (one) one->here = 1;
            }
        }
      if (rc == 0 && bssh_target_write (&to, local, "", 0) < 0)     /* an empty file */
        rc = ms_fail (&t, local, strerror (errno));
      if (!to.had) break;
      struct ce_side here = bssh_side_here (to.fd), there;
      ms_look (&t, MS_FSTAT, remote, &there);
      last = ce_decide (rc == 0, to.n, round, to.n > before, &here, &there);
      if (last != CE_MORE) break;
      at = to.n;
      end = 0;
    }
  for (int i = 0; i < MS_AT_ONCE; i++) free (q[i].p);
  if (last == CE_MIXED) bssh_copy_mixed (t.what, local);
  if (rc == 0) rc = ms_close (&t, remote);
  if (bssh_target_end (&to, last) < 0 && rc == 0)
    rc = ms_fail (&t, local, strerror (errno));
  ms_end (&t);
  return rc;
}

#endif
