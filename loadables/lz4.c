/* SPDX-License-Identifier: MIT */
/* lz4.c — lz4(1) as a bash builtin, over the vendored liblz4 (loadables/_lz4,
 * BSD-2-Clause). Also unlz4 and lz4cat (loadables/unlz4.c, lz4cat.c).
 *
 *   lz4 [arg] [input] [output]
 *   lz4 -m [arg] FILE...
 *
 * Follows Debian's lz4 1.10 command line: the first operand is the input and
 * the second the output; -m takes every operand as an input. Without an
 * output name, FILE becomes FILE.lz4, and FILE.lz4 (or -d) becomes FILE.
 * Input is kept unless --rm. The frame is the reference LZ4 frame format
 * with a content checksum, 4 MiB independent blocks unless -B says
 * otherwise; small inputs get the smallest block size that holds them, as
 * the reference program's single-pass path does, so the bytes match.
 * Messages and exit codes are the reference program's, which reports
 * fatal errors as "Error N : ..." and exits with N.
 *
 * Copyright (c) 2026 bash_linux contributors
 * MIT License — full text in the repository's LICENSE file.
 */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <limits.h>
#include <dirent.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>
#include "loadables.h"
#include "utility-signal.h"
#include "write-all.h"
#include "temp-files.h"
#include "_lz4_lz4.h"
#include "_lz4_lz4hc.h"
#define LZ4F_STATIC_LINKING_ONLY
#include "_lz4_lz4frame.h"
#include "byte-order.h"
#include "zstd-lz4-bench.h"
#include "clock.h"
#include "read-all.h"
#include "_lz4_xxhash.h"

#define LZ_CHUNK (4u << 20)
#define LZ_MAGIC 0x184D2204u
#define LZ_LEGACY_MAGIC 0x184C2102u
#define LZ_LEGACY_BLOCK (8u << 20)
#define LZ_STDIN "stdin"
#define LZ_STDOUT "stdout"
#define LZ_NULL "/dev/null"
#define LZ_TEMP ".tmp.XXXXXX"

enum { OM_AUTO, OM_COMPRESS, OM_DECOMPRESS, OM_TEST, OM_LIST };

struct lzopt {
  int level, overwrite, pass_through, remove, test, legacy;
  int block_id, linked, block_ck, stream_ck, content_size, favor_dec, sparse;
  unsigned threads;
};

static int lz_display;          /* the reference program's display level */
static int lz_fatal;            /* nonzero: an "Error N" ended the run */
static int lz_updated;          /* one progress line per run */
/* -D DICT (r81-a3-007): the last 64 KiB of DICT, as lz4 1.10 keeps it, and
   the digested form compression uses. NULL without -D. */
static char *lz_dict;
static size_t lz_dict_size;
static LZ4F_CDict *lz_cdict;
#define LZ_DICT_MAX (64u << 10)

static void
lz_say (int level, const char *fmt, ...)
{
  va_list ap;
  if (lz_display < level) return;
  va_start (ap, fmt);
  vfprintf (stderr, fmt, ap);
  va_end (ap);
  fflush (stderr);
}

/* A fatal error: the reference program prints this and exits with N. */
static int
lz_die (int n, const char *fmt, ...)
{
  va_list ap;
  fflush (stdout);
  if (lz_display >= 1)
    {
      fprintf (stderr, "Error %d : ", n);
      va_start (ap, fmt);
      vfprintf (stderr, fmt, ap);
      va_end (ap);
      fprintf (stderr, " \n");
      fflush (stderr);
    }
  lz_fatal = n;
  return -1;
}

static int is_stdin (const char *n) { return !strcmp (n, LZ_STDIN); }
static int is_stdout (const char *n) { return !strcmp (n, LZ_STDOUT); }
static int is_null (const char *n) { return !strcmp (n, LZ_NULL); }

static void
lz_progress (const char *fmt, ...)
{
  va_list ap;
  if (lz_display < 2 || lz_updated) return;
  lz_updated = 1;
  va_start (ap, fmt);
  vfprintf (stderr, fmt, ap);
  va_end (ap);
  fflush (stderr);
}

static void
lz_blank (void)
{
  lz_say (2, "\r%79s\r", "");
}

static int
write_all (int fd, const void *buf, size_t n)
{
  return bos_stopped () ? -1 : bos_write_all (fd, buf, n);
}

/* Read until N bytes or end of input; -1 on a read error. */
static ssize_t
read_full (int fd, void *buf, size_t n)
{
  size_t got = 0;
  while (got < n)
    {
      if (bos_stopped ()) return -1;
      ssize_t r = read (fd, (char *) buf + got, n - got);
      if (r < 0) { if (errno == EINTR && !bos_stopped ()) continue; return -1; }
      if (r == 0) break;
      got += (size_t) r;
    }
  return (ssize_t) got;
}

/* Keep 0 and 1 for the caller's standard streams, even when closed. */
static int
lz_private_fd (int fd)
{
  if (fd < 0 || fd > 2) return fd;
  int high = fcntl (fd, F_DUPFD_CLOEXEC, 3);
  int error = errno;
  close (fd);
  errno = error;
  return high;
}

static int
open_src (const char *name)
{
  struct stat st;
  int fd;
  if (is_stdin (name)) return 0;
  if (stat (name, &st) == 0 && S_ISDIR (st.st_mode))
    {
      lz_say (1, "lz4: %s is a directory -- ignored \n", name);
      return -1;
    }
  fd = lz_private_fd (open (name, O_RDONLY));
  if (fd < 0) lz_say (1, "%s: %s \n", name, strerror (errno));
  return fd;
}

/* Load the dictionary NAME: its last 64 KiB, as lz4 1.10 reads it. 0, or
   -1 after lz4's "Error 27" for a dictionary it cannot read. */
static int
lz_load_dict (const char *name)
{
  char *buf = malloc (2 * LZ_DICT_MAX);
  size_t have = 0;
  ssize_t n;
  int fd;
  if (!buf) return lz_die (31, "Allocation error : can't allocate buffers");
  if ((fd = open_src (name)) < 0)
    { free (buf); return lz_die (27, "Dictionary error : could not open dictionary file"); }
  while ((n = read_full (fd, buf + have, 2 * LZ_DICT_MAX - have)) > 0)
    {
      have += (size_t) n;
      if (have > LZ_DICT_MAX)
        {
          memmove (buf, buf + have - LZ_DICT_MAX, LZ_DICT_MAX);
          have = LZ_DICT_MAX;
        }
    }
  if (fd) close (fd);
  if (n < 0)
    { free (buf); return lz_die (27, "Dictionary error : error reading dictionary file"); }
  lz_dict = buf; lz_dict_size = have;
  if (have && !(lz_cdict = LZ4F_createCDict (buf, have)))
    return lz_die (30, "Allocation error : can't create LZ4F context");
  return 0;
}

/* LZ4F_decompress, with the -D dictionary when there is one. */
static size_t
lz_decompress (LZ4F_dctx *dc, void *dst, size_t *dsz, const void *src, size_t *ssz)
{
  if (lz_dict_size)
    return LZ4F_decompress_usingDict (dc, dst, dsz, src, ssz, lz_dict, lz_dict_size, NULL);
  return LZ4F_decompress (dc, dst, dsz, src, ssz, NULL);
}

/* The output: stdout, or a file, asking before replacing one. */
static int
open_dst (const char *name, const struct lzopt *o, char *temp)
{
  int fd;
  if (is_stdout (name)) { fflush (stdout); return 1; }
  if (!o->overwrite && !is_null (name) && access (name, F_OK) == 0)
    {
      int t = open (name, O_RDONLY);
      if (t >= 0)
        {
          char c = 0, d;
          close (t);
          if (lz_display <= 1)
            {
              fprintf (stderr, "%s already exists; not overwritten  \n", name);
              return -1;
            }
          fprintf (stderr, "%s already exists; do you want to overwrite (y/N) ? ", name);
          fflush (stderr);
          if (read (0, &c, 1) != 1) c = 0;
          if (c != 'y' && c != 'Y')
            {
              fprintf (stderr, "    not overwritten  \n");
              return -1;
            }
          d = c;
          while (d != '\n' && read (0, &d, 1) == 1)
            ;
        }
    }
  struct stat st;
  char *real;
  fd = -1;
  /* A missing source or damaged frame must not destroy the old file. A new
     one takes its place, but not that of a file with other names or another
     owner, or one that cannot be written: those are opened as lz4 does. */
  if (!stat (name, &st) && S_ISREG (st.st_mode) && st.st_nlink == 1 && st.st_uid == geteuid ()
      && !access (name, W_OK) && (real = realpath (name, NULL)))
    {
      int made = snprintf (temp, PATH_MAX, "%s" LZ_TEMP, real) < PATH_MAX ? bos_temp_open (temp) : -1;
      free (real);
      if (made >= 0 && ((fd = lz_private_fd (made)) < 0 || fchown (fd, (uid_t) -1, st.st_gid)
                        || fchmod (fd, st.st_mode & 0777)))
        {
          if (fd >= 0) close (fd);
          fd = -1;
          unlink (temp);
        }
      if (fd < 0) { bos_temp_done (temp); *temp = 0; }
    }
  if (fd < 0) fd = lz_private_fd (open (name, O_WRONLY | O_CREAT | O_TRUNC, 0666));
  if (fd < 0) lz_say (1, "%s: %s\n", name, strerror (errno));
  return fd;
}

static int
lz_finish_dst (const char *name, char *temp, int rc)
{
  if (!*temp) return rc;
  char real[PATH_MAX];      /* NAME, or the file that a link of this name leads to */
  snprintf (real, sizeof real, "%.*s", (int) (strlen (temp) - strlen (LZ_TEMP)), temp);
  if (!rc && rename (temp, real))
    { lz_say (1, "%s: %s\n", name, strerror (errno)); rc = 1; }
  if (rc) unlink (temp);
  bos_temp_done (temp);
  *temp = 0;
  return rc;
}

/* The source's times, owner and mode go to the output, as lz4 does. */
static void
copy_stat (const char *dst, const struct stat *st)
{
  struct timespec ts[2];
  ts[0] = st->st_atim;
  ts[1] = st->st_mtim;
  utimensat (AT_FDCWD, dst, ts, 0);
  if (chown (dst, st->st_uid, st->st_gid) < 0) { /* as lz4: ignored */ }
  chmod (dst, st->st_mode & 07777);
}

static LZ4F_preferences_t
lz_prefs (const struct lzopt *o)
{
  LZ4F_preferences_t p;
  memset (&p, 0, sizeof p);
  p.autoFlush = 1;
  p.compressionLevel = o->level;
  p.favorDecSpeed = o->favor_dec;
  p.frameInfo.blockMode = o->linked ? LZ4F_blockLinked : LZ4F_blockIndependent;
  p.frameInfo.blockSizeID = (LZ4F_blockSizeID_t) o->block_id;
  p.frameInfo.blockChecksumFlag = o->block_ck ? LZ4F_blockChecksumEnabled : LZ4F_noBlockChecksum;
  p.frameInfo.contentChecksumFlag = o->stream_ck ? LZ4F_contentChecksumEnabled : LZ4F_noContentChecksum;
  return p;
}

static int
legacy_block (const char *src, int n, char *dst, int cap, int level)
{
  if (level < 3)
    return LZ4_compress_fast (src, dst, n, cap, level < 0 ? -level : 1);
  return LZ4_compress_HC (src, dst, n, cap, level);
}

/* Each worker gets a private frame context and, for linked blocks, the
   previous chunk's final 64 KiB. The caller owns the header, checksum and fd. */
struct lz_job {
  LZ4F_preferences_t prefs;
  char *src, *dst, *prefix;
  size_t size, capacity, made;
  pthread_t thread;
  int started;
};

static void *
lz_encode_job (void *ptr)
{
  struct lz_job *j = ptr;
  LZ4F_cctx *c = NULL;
  j->made = LZ4F_createCompressionContext (&c, LZ4F_VERSION);
  if (LZ4F_isError (j->made)) return NULL;
  j->prefs.frameInfo.contentSize = 0;
  j->prefs.frameInfo.contentChecksumFlag = LZ4F_noContentChecksum;
  if (j->prefix)
    j->made = LZ4F_compressBegin_usingDict (c, j->dst, j->capacity, j->prefix, LZ_DICT_MAX, &j->prefs);
  else
    j->made = LZ4F_compressBegin_usingCDict (c, j->dst, j->capacity, lz_cdict, &j->prefs);
  if (!LZ4F_isError (j->made))
    j->made = LZ4F_compressUpdate (c, j->dst, j->capacity, j->src, j->size, NULL);
  LZ4F_freeCompressionContext (c);
  return NULL;
}

/* The first 4 MiB have already been read. Limit in-flight data even when
   -T0 detects a large machine. No worker calls the shell or writes output. */
static int
lz_parallel (int in, int out, const struct lzopt *o, const LZ4F_preferences_t *prefs,
             char *ib, char *ob, size_t cap, unsigned long long *read_size, unsigned long long *written)
{
  struct lz_job jobs[4] = { 0 };
  unsigned width = o->threads > 4 ? 4 : o->threads;
  int rc = 0, first = 1, end = 0;
  const char *history = NULL;
  XXH32_state_t *sum = o->stream_ck ? XXH32_createState () : NULL;
  if (o->stream_ck && !sum) return lz_die (31, "Allocation error : can't allocate buffers");
  if (sum) XXH32_reset (sum, 0);
  jobs[0].src = ib; jobs[0].dst = ob;
  while (!end && !rc)
    {
      unsigned n = 0;
      for (; n < width; n++)
        {
          struct lz_job *j = jobs + n;
          if (!j->src) j->src = malloc (LZ_CHUNK);
          if (!j->dst) j->dst = malloc (cap);
          if (!j->src || !j->dst) { rc = lz_die (31, "Allocation error : can't allocate buffers"); break; }
          if (history)
            {
              if (!j->prefix) j->prefix = malloc (LZ_DICT_MAX);
              if (!j->prefix) { rc = lz_die (31, "Allocation error : can't allocate history"); break; }
              memcpy (j->prefix, history, LZ_DICT_MAX);
            }
          ssize_t got = first ? LZ_CHUNK : read_full (in, j->src, LZ_CHUNK);
          if (got < 0) { rc = lz_die (47, "Read error"); break; }
          if (!got) { end = 1; break; }
          if (!first) *read_size += got;
          first = 0;
          j->size = got; j->capacity = cap; j->prefs = *prefs;
          if (o->linked && got == LZ_CHUNK) history = j->src + LZ_CHUNK - LZ_DICT_MAX;
          /* The shell's signal handlers are for its own thread. */
          sigset_t all, old;
          sigfillset (&all);
          if (width > 1 && !pthread_sigmask (SIG_BLOCK, &all, &old))
            {
              j->started = pthread_create (&j->thread, NULL, lz_encode_job, j) == 0;
              pthread_sigmask (SIG_SETMASK, &old, NULL);
            }
          else j->started = 0;
          if (!j->started) lz_encode_job (j);
          if (sum) XXH32_update (sum, j->src, j->size);
          if (got < LZ_CHUNK) { end = 1; n++; break; }
        }
      for (unsigned i = 0; i < n; i++)
        {
          struct lz_job *j = jobs + i;
          if (j->started) pthread_join (j->thread, NULL);
          if (rc) continue;
          if (LZ4F_isError (j->made)) rc = lz_die (45, "Compression failed : %s", LZ4F_getErrorName (j->made));
          else if (write_all (out, j->dst, j->made)) rc = lz_die (46, "Write error : cannot write compressed block");
          else *written += j->made;
        }
      if (!rc) lz_progress ("\rRead : %u MiB   ==> %.2f%%   ", (unsigned) (*read_size >> 20),
                            (double) *written / *read_size * 100.);
    }
  if (!rc)
    {
      unsigned char tail[8] = { 0 };
      if (sum) bos_put_le32 (tail + 4, XXH32_digest (sum));
      if (write_all (out, tail, sum ? 8 : 4)) rc = lz_die (49, "Write error : cannot write end of frame");
      *written += sum ? 8 : 4;
    }
  if (sum) XXH32_freeState (sum);
  for (unsigned i = 0; i < width; i++)
    {
      free (jobs[i].prefix);
      if (i) { free (jobs[i].src); free (jobs[i].dst); }
    }
  return rc;
}

/* Compress SRC into DST. 0, 1 for a file that was skipped, -1 fatal. */
static int
compress_one (const char *src, const char *dst, const struct lzopt *o)
{
  int in, out, rc = 0;
  unsigned long long insize = 0, outsize = 0;
  char *ibuf = NULL, *obuf = NULL;
  size_t ocap;
  ssize_t n;
  struct stat st;
  LZ4F_preferences_t prefs = lz_prefs (o);
  LZ4F_cctx *ctx = NULL;

  double started = bos_now_seconds ();
  clock_t cpu = clock ();
  if (o->threads > 1) lz_say (3, "Using %u threads for compression \n", o->threads);
  if ((in = open_src (src)) < 0) return 1;
  struct stat target;
  if (!is_stdout (dst) && !fstat (in, &st) && !stat (dst, &target) && S_ISREG (st.st_mode)
      && st.st_dev == target.st_dev && st.st_ino == target.st_ino)
    { if (in) close (in); lz_say (1, "%s: input and output are the same file\n", src); return 1; }
  char temp[PATH_MAX] = "";
  if ((out = open_dst (dst, o, temp)) < 0) { if (in) close (in); return 1; }
  if (o->content_size)
    prefs.frameInfo.contentSize = (fstat (in, &st) == 0 && S_ISREG (st.st_mode)) ? (unsigned long long) st.st_size : 0;

  if (o->legacy)
    {
      unsigned char hdr[4] = { 0x02, 0x21, 0x4C, 0x18 };
      ibuf = malloc (LZ_LEGACY_BLOCK);
      ocap = (size_t) LZ4_compressBound (LZ_LEGACY_BLOCK) + 4;
      obuf = malloc (ocap);
      if (!ibuf || !obuf) { rc = lz_die (31, "Allocation error : can't allocate buffers"); goto done; }
      if (write_all (out, hdr, 4) < 0) { rc = lz_die (44, "Write error : cannot write header"); goto done; }
      outsize = 4;
      while ((n = read_full (in, ibuf, LZ_LEGACY_BLOCK)) > 0)
        {
          int c = legacy_block (ibuf, (int) n, obuf + 4, (int) ocap - 4, o->level);
          if (c <= 0) { rc = lz_die (51, "fast compression failed"); goto done; }
          obuf[0] = (char) c; obuf[1] = (char) (c >> 8); obuf[2] = (char) (c >> 16); obuf[3] = (char) (c >> 24);
          if (write_all (out, obuf, (size_t) c + 4) < 0) { rc = lz_die (38, "Write error : cannot write compressed block"); goto done; }
          insize += (unsigned long long) n; outsize += (unsigned long long) c + 4;
          lz_progress ("\rRead : %u MiB   ==> %.2f%%   ", (unsigned) (insize >> 20), (double) outsize / (double) insize * 100);
        }
      if (n < 0) { rc = lz_die (40, "Error reading %s ", src); goto done; }
    }
  else
    {
      if (LZ4F_isError (LZ4F_createCompressionContext (&ctx, LZ4F_VERSION)))
        { rc = lz_die (30, "Allocation error : can't create LZ4F context"); goto done; }
      ibuf = malloc (LZ_CHUNK);
      ocap = LZ4F_compressFrameBound (LZ_CHUNK, &prefs);
      obuf = malloc (ocap);
      if (!ibuf || !obuf) { rc = lz_die (31, "Allocation error : can't allocate buffers"); goto done; }
      n = read_full (in, ibuf, LZ_CHUNK);
      if (n < 0) { rc = lz_die (40, "Error reading %s ", src); goto done; }
      insize = (unsigned long long) n;
      if ((size_t) n < LZ_CHUNK)
        {
          /* One pass: the frame takes the smallest block size that fits. */
          size_t c = LZ4F_compressFrame_usingCDict (ctx, obuf, ocap, ibuf, (size_t) n, lz_cdict, &prefs);
          if (LZ4F_isError (c)) { rc = lz_die (41, "Compression failed : %s", LZ4F_getErrorName (c)); goto done; }
          outsize = c;
          lz_progress ("\rRead : %u MiB   ==> %.2f%%   ", (unsigned) (insize >> 20), (double) outsize / (double) (insize + !insize) * 100);
          if (write_all (out, obuf, c) < 0) { rc = lz_die (42, "Write error : failed writing single-block compressed frame"); goto done; }
        }
      else
        {
          size_t c = LZ4F_compressBegin_usingCDict (ctx, obuf, ocap, lz_cdict, &prefs);
          if (LZ4F_isError (c)) { rc = lz_die (44, "File header generation failed : %s", LZ4F_getErrorName (c)); goto done; }
          if (write_all (out, obuf, c) < 0) { rc = lz_die (38, "Write error : cannot write compressed block"); goto done; }
          outsize = c;
          rc = lz_parallel (in, out, o, &prefs, ibuf, obuf, ocap, &insize, &outsize);
          if (rc) goto done;
        }
    }

  if (out != 1 && close (out) < 0) { out = -1; rc = lz_die (49, "Write error : cannot write end of frame"); goto done; }
  out = -1;
  if ((rc = lz_finish_dst (dst, temp, 0))) goto done;
  if (!o->legacy && !is_stdin (src) && !is_stdout (dst) && !is_null (dst) && stat (src, &st) == 0)
    copy_stat (dst, &st);
  if (o->remove && !is_stdin (src) && remove (src) != 0)
    { rc = lz_die (50, "Remove error : %s: %s", src, strerror (errno)); goto done; }
  lz_blank ();
  lz_say (2, o->legacy ? "Compressed %llu bytes into %llu bytes ==> %.2f%% \n"
                       : "Compressed %llu bytes into %llu bytes ==> %.2f%%\n",
          insize, outsize, (double) outsize / (double) (insize + !insize) * 100.);
  if (lz_display >= 3)
    {
      double elapsed = bos_now_seconds () - started;
      if (elapsed > 0)
        lz_say (3, "Done in %.2f s ==> %.2f MiB/s  (cpu load : %.0f%%)\n", elapsed,
                insize / elapsed / (1u << 20), (clock () - cpu) * 100. / CLOCKS_PER_SEC / elapsed);
    }
done:
  if (in > 0) close (in);
  if (out > 1) close (out);
  if (*temp) lz_finish_dst (dst, temp, 1);
  if (ctx) LZ4F_freeCompressionContext (ctx);
  free (ibuf); free (obuf);
  return rc;
}

/* Delay the final byte of a hole until EOF. A zero run may span any
   number of output buffers, even across frame boundaries. */
struct lz_sparse { int enabled, trailing; };

static int
lz_store (int fd, const void *data, size_t size, struct lz_sparse *sparse)
{
  static const unsigned char zeros[4096];
  const unsigned char *p = data;
  if (!size) return 0;
  sparse->trailing = 0;
  if (!sparse->enabled || size < sizeof zeros) return write_all (fd, p, size);
  size_t start = 0;
  for (size_t pos = 0; pos + sizeof zeros <= size;)
    {
      if (memcmp (p + pos, zeros, sizeof zeros)) { pos += sizeof zeros; continue; }
      if (pos > start && write_all (fd, p + start, pos - start)) return -1;
      start = pos;
      do pos += sizeof zeros;
      while (pos + sizeof zeros <= size && !memcmp (p + pos, zeros, sizeof zeros));
      if (pos == size) sparse->trailing = 1;
      if (lseek (fd, (off_t) (pos - start), SEEK_CUR) < 0) return -1;
      start = pos;
    }
  return write_all (fd, p + start, size - start);
}

/* Legacy frames: 4-byte little-endian block sizes, each block at most 8 MiB.
   The stream ends at end of input or at a word that is another magic. */
static int
decode_legacy (int in, int out, int test, struct lz_sparse *sparse, unsigned long long *total, int *next_magic, unsigned char *next)
{
  char *ib = malloc (LZ4_compressBound (LZ_LEGACY_BLOCK)), *ob = malloc (LZ_LEGACY_BLOCK);
  unsigned char h[4];
  int rc = 0;
  if (!ib || !ob) { free (ib); free (ob); return lz_die (31, "Allocation error : can't allocate buffer for legacy decoding"); }
  for (;;)
    {
      ssize_t r = read_full (in, h, 4);
      uint32_t sz;
      int d;
      if (r == 0) break;
      if (r != 4) { rc = lz_die (61, "Error: cannot read block size in Legacy format"); break; }
      sz = (uint32_t) h[0] | (uint32_t) h[1] << 8 | (uint32_t) h[2] << 16 | (uint32_t) h[3] << 24;
      if (sz > (uint32_t) LZ4_compressBound (LZ_LEGACY_BLOCK))
        {
          /* Another frame begins. */
          memcpy (next, h, 4); *next_magic = 1;
          break;
        }
      if (read_full (in, ib, sz) != (ssize_t) sz) { rc = lz_die (63, "Read error : cannot access compressed block !"); break; }
      d = LZ4_decompress_safe (ib, ob, (int) sz, LZ_LEGACY_BLOCK);
      if (d < 0) { rc = lz_die (64, "Decoding Failed ! Corrupted input detected !"); break; }
      if (!test && lz_store (out, ob, (size_t) d, sparse) < 0) { rc = lz_die (70, "Write error : cannot write decoded block"); break; }
      *total += (unsigned long long) d;
    }
  free (ib); free (ob);
  return rc;
}

/* Decode everything from IN, frame after frame, as one LZ4F stream. */
static int
decode_stream (int in, int out, const struct lzopt *o, unsigned long long *total, struct lz_sparse *sparse)
{
  unsigned char magic[4];
  int first = 1, have = 0, rc = 0;
  struct stat st;
  sparse->enabled = !o->test && (o->sparse > 0 || (!o->sparse && out != 1))
               && !fstat (out, &st) && S_ISREG (st.st_mode) && !st.st_size
               && !(fcntl (out, F_GETFL) & O_APPEND);
  *total = 0;
  for (;;)
    {
      uint32_t m;
      ssize_t r;
      if (!have)
        {
          r = read_full (in, magic, 4);
          if (r == 0) return 0;
          if (r != 4) return lz_die (40, "Unrecognized header : Magic Number unreadable");
        }
      have = 0;
      m = (uint32_t) magic[0] | (uint32_t) magic[1] << 8 | (uint32_t) magic[2] << 16 | (uint32_t) magic[3] << 24;
      if ((m & 0xFFFFFFF0u) == 0x184D2A50u)
        {
          unsigned char s[4]; uint32_t skip; char buf[16384];
          if (read_full (in, s, 4) != 4) return lz_die (42, "Stream error : skippable size unreadable");
          skip = (uint32_t) s[0] | (uint32_t) s[1] << 8 | (uint32_t) s[2] << 16 | (uint32_t) s[3] << 24;
          while (skip)
            {
              size_t t = skip < sizeof buf ? skip : sizeof buf;
              if (read_full (in, buf, t) != (ssize_t) t) return lz_die (43, "Stream error : cannot skip skippable area");
              skip -= (uint32_t) t;
            }
          first = 0;
          continue;
        }
      if (m == LZ_LEGACY_MAGIC)
        {
          int nm = 0;
          if ((rc = decode_legacy (in, out, o->test, sparse, total, &nm, magic)) < 0) return rc;
          first = 0;
          if (!nm) return 0;
          have = 1;
          continue;
        }
      if (m == LZ_MAGIC)
        {
          /* The frame and whatever follows it go through one decoder. */
          LZ4F_dctx *dc;
          size_t hint, icap = 64 * 1024, ocap = LZ_CHUNK;
          unsigned char *ib, *ob;
          if (LZ4F_isError (LZ4F_createDecompressionContext (&dc, LZ4F_VERSION)))
            return lz_die (60, "Can't create LZ4F context");
          ib = malloc (icap); ob = malloc (ocap);
          if (!ib || !ob) { free (ib); free (ob); LZ4F_freeDecompressionContext (dc); return lz_die (61, "Allocation error : not enough memory"); }
          {
            size_t isz = 4, osz = 0;
            hint = lz_decompress (dc, ob, &osz, magic, &isz);
          }
          while (!LZ4F_isError (hint))
            {
              size_t pos = 0;
              r = read (in, ib, icap);
              if (r < 0) { if (errno == EINTR && !bos_stopped ()) continue; rc = lz_die (26, "Read error"); break; }
              if (r == 0) break;
              while (pos < (size_t) r)
                {
                  size_t isz = (size_t) r - pos, osz = ocap;
                  hint = lz_decompress (dc, ob, &osz, ib + pos, &isz);
                  if (LZ4F_isError (hint)) break;
                  if (!isz && !osz) { rc = lz_die (26, "LZ4F frame decoding could not complete: invalid frame"); goto fin; }
                  pos += isz;
                  if (osz)
                    {
                      if (!o->test && lz_store (out, ob, osz, sparse) < 0) { rc = lz_die (70, "Write error : cannot write decoded block"); goto fin; }
                      *total += osz;
                    }
                  lz_progress ("\rDecompressed : %u MiB  ", (unsigned) (*total >> 20));
                }
              /* Flush what the decoder still holds. */
              while (hint != 0 && !LZ4F_isError (hint))
                {
                  size_t isz = 0, osz = ocap, h;
                  /* A partial header can still trigger a zero-byte copy. */
                  h = lz_decompress (dc, ob, &osz, ib, &isz);
                  if (LZ4F_isError (h)) { hint = h; break; }
                  if (!osz) break;
                  hint = h;
                  if (!o->test && lz_store (out, ob, osz, sparse) < 0) { rc = lz_die (70, "Write error : cannot write decoded block"); goto fin; }
                  *total += osz;
                }
              if (rc == 0 && bos_program_is_dead ()) { rc = -1; break; }
            }
          if (rc == 0 && LZ4F_isError (hint))
            rc = lz_die (34, "Decompression error : %s", LZ4F_getErrorName (hint));
          else if (rc == 0 && hint != 0)
            rc = lz_die (26, "LZ4F frame decoding could not complete: invalid frame");
        fin:
          free (ib); free (ob);
          LZ4F_freeDecompressionContext (dc);
          return rc;
        }
      if (first)
        {
          if (!o->test && o->overwrite && o->pass_through)
            {
              char buf[65536];
              if (write_all (out, magic, 4) < 0) return lz_die (50, "Pass-through write error");
              *total += 4;
              while ((r = read (in, buf, sizeof buf)) != 0)
                {
                  if (r < 0) { if (errno == EINTR && !bos_program_is_dead ()) continue; return lz_die (51, "Read Error"); }
                  if (write_all (out, buf, (size_t) r) < 0) return lz_die (50, "Pass-through write error");
                  *total += (unsigned long long) r;
                }
              return 0;
            }
          return lz_die (44, "Unrecognized header : file cannot be decoded");
        }
      {
        off_t pos = lseek (in, 0, SEEK_CUR);
        lz_say (2, "Stream followed by undecodable data ");
        if (pos != (off_t) -1) lz_say (2, "at position %i ", (int) pos);
        lz_say (2, "\n");
      }
      return 1;
    }
}

/* Decode SRC into an already open OUT. 0, 1 skipped, -1 fatal. */
static int
decompress_src (const char *src, int out, const struct lzopt *o)
{
  unsigned long long total = 0;
  int in = open_src (src), rc;
  if (in < 0) return 1;
  struct lz_sparse sparse = { 0 };
  rc = decode_stream (in, out, o, &total, &sparse);
  if (sparse.trailing && (lseek (out, -1, SEEK_CUR) < 0 || write_all (out, "", 1)))
    rc = lz_die (70, "Write error : cannot write decoded block");
  if (in) close (in);
  if (rc < 0) return rc;

  lz_blank ();
  lz_say (2, "%-30.30s : decoded %llu bytes \n", src, total);
  return rc;
}

static int
decompress_one (const char *src, const char *dst, const struct lzopt *o)
{
  struct stat st;
  int have_st, out, rc;
  if (!is_stdout (dst) && !is_null (dst) && !is_stdin (src))
    {
      struct stat target;
      if (!stat (src, &st) && !stat (dst, &target) && st.st_dev == target.st_dev && st.st_ino == target.st_ino)
        { lz_say (1, "%s: input and output are the same file\n", src); return 1; }
    }
  char temp[PATH_MAX] = "";
  if ((out = open_dst (dst, o, temp)) < 0) return 1;
  have_st = !is_stdin (src) && stat (src, &st) == 0;
  rc = decompress_src (src, out, o);
  if (out != 1 && close (out) && !rc) rc = lz_die (70, "Write error : cannot write decoded block");
  rc = lz_finish_dst (dst, temp, rc);
  if (!rc && o->remove && !is_stdin (src) && unlink (src))
    return lz_die (45, "Remove error : %s: %s", src, strerror (errno));
  if (rc == 0 && have_st && !is_stdout (dst) && !is_null (dst))
    copy_stat (dst, &st);
  return rc;
}

/* --list: what lz4 1.10 prints for each file on stdout: a summary row per
   file, or with -v a table of its frames. */
enum { LF_LZ4, LF_LEGACY, LF_SKIP };
static const char *const lf_names[] = { "LZ4Frame", "LegacyFrame", "SkippableFrame" };

static void
lf_verbose (const char *fmt, ...)
{
  va_list ap;
  if (lz_display < 3) return;
  va_start (ap, fmt);
  vprintf (fmt, ap);
  va_end (ap);
}

static const char *
lf_human (double v, char *buf, size_t n)
{
  static const char units[] = "KMGTPEZY";
  int i = -1;
  while (v >= 1024 && i < 7) { v /= 1024; i++; }
  if (i < 0) snprintf (buf, n, "%.2f", v);
  else snprintf (buf, n, "%.2f%c", v, units[i]);
  return buf;
}

static const char *
lf_block (const LZ4F_frameInfo_t *fi, char *buf)
{
  buf[0] = 'B';
  buf[1] = (char) ('0' + (int) fi->blockSizeID);
  buf[2] = fi->blockMode == LZ4F_blockLinked ? 'D' : 'I';
  buf[3] = 0;
  return buf;
}

/* Size of the blocks after a frame header, end mark and checksum included;
   reading stops at end of input, as the reference program's does. */
static unsigned long long
lf_skip_blocks (int fd, int block_ck, int content_ck)
{
  unsigned long long total = 0;
  unsigned char h[4];
  for (;;)
    {
      uint32_t sz;
      if (read_full (fd, h, 4) != 4) return total;
      total += 4;
      sz = bos_le32 (h) & 0x7FFFFFFFu;
      if (sz == 0)
        {
          if (content_ck)
            {
              if (lseek (fd, 4, SEEK_CUR) == (off_t) -1) return 0;
              total += 4;
            }
          return total;
        }
      total += sz + (block_ck ? 4u : 0u);
      if (lseek (fd, (off_t) sz + (block_ck ? 4 : 0), SEEK_CUR) == (off_t) -1) return 0;
    }
}

#define LF_UNDECODABLE ((unsigned long long) -1)

static unsigned long long
lf_skip_legacy (int fd)
{
  unsigned long long total = 0;
  unsigned char h[4];
  for (;;)
    {
      ssize_t r = read_full (fd, h, 4);
      uint32_t sz;
      if (r == 0) return total;
      if (r != 4) return LF_UNDECODABLE;
      sz = bos_le32 (h);
      if (sz == LZ_LEGACY_MAGIC || sz == LZ_MAGIC || (sz & 0xFFFFFFF0u) == 0x184D2A50u)
        return lseek (fd, -4, SEEK_CUR) == (off_t) -1 ? LF_UNDECODABLE : total;
      total += 4 + (unsigned long long) sz;
      if (lseek (fd, (off_t) sz, SEEK_CUR) == (off_t) -1) return LF_UNDECODABLE;
    }
}

/* List one file. 0 when every frame was recognized, 1 otherwise, -1 fatal. */
static int
list_one (const char *path, int idx, int count)
{
  const char *base = strrchr (path, '/');
  struct stat st;
  int fd, ok = 0, eq_type = 1, eq_block = 1, all_size = 1, last_type = LF_LZ4;
  unsigned long long frames = 0, content = 0;
  LZ4F_frameInfo_t last;
  char b0[8], b1[32], b2[32];

  base = base ? base + 1 : path;
  memset (&last, 0, sizeof last);
  if (stat (path, &st) != 0 || !S_ISREG (st.st_mode) || (fd = open (path, O_RDONLY)) < 0)
    {
      lz_say (1, "lz4: %s is not a regular file \n", path);
      return 1;
    }
  lf_verbose ("%s(%llu/%llu)\n", base, (unsigned long long) idx + 1, (unsigned long long) count);
  lf_verbose ("    %6s %14s %5s %8s %20s %20s %9s\n",
          "Frame", "Type", "Block", "Checksum", "Compressed", "Uncompressed", "Ratio");
  for (;;)
    {
      unsigned char hb[LZ4F_HEADER_SIZE_MAX] = { 0 };
      LZ4F_frameInfo_t fi;
      int type = LF_LZ4;
      unsigned long long fsize = 0;
      ssize_t r = read_full (fd, hb, 4);
      uint32_t m;
      if (r == 0) break;
      ok = 0;
      if (r != 4) { close (fd); return lz_die (40, "Unrecognized header : Magic Number unreadable"); }
      memset (&fi, 0, sizeof fi);
      m = bos_le32 (hb);
      if ((m & 0xFFFFFFF0u) == 0x184D2A50u)
        {
          unsigned char s[4];
          uint32_t sz;
          type = LF_SKIP;
          if (last_type != LF_SKIP && frames) eq_type = 0;
          eq_block = 0; all_size = 0;
          if (read_full (fd, s, 4) != 4) { close (fd); return lz_die (42, "Stream error : skippable size unreadable"); }
          sz = bos_le32 (s);
          if (lseek (fd, (off_t) sz, SEEK_CUR) == (off_t) -1) { close (fd); return lz_die (43, "Stream error : cannot skip skippable area"); }
          lf_verbose ("    %6llu %14s %5s %8s %20llu %20s %9s\n", frames + 1, lf_names[type], "-", "-",
                  (unsigned long long) sz + 8, "-", "-");
          ok = 1;
        }
      else if (m == LZ_LEGACY_MAGIC)
        {
          type = LF_LEGACY;
          if (last_type != LF_LEGACY && frames) eq_type = 0;
          eq_block = 0; all_size = 0;
          fsize = lf_skip_legacy (fd);
          if (fsize == LF_UNDECODABLE) lz_say (1, "Corrupted legacy frame \n");
          else if (fsize)
            {
              lf_verbose ("    %6llu %14s %5s %8s %20llu %20s %9s\n", frames + 1, lf_names[type], "-", "-",
                      fsize + 4, "-", "-");
              ok = 1;
            }
        }
      else if (m == LZ_MAGIC)
        {
          size_t hsize;
          LZ4F_dctx *dc;
          if (last_type != LF_LZ4) eq_type = 0;
          r = read_full (fd, hb + 4, LZ4F_HEADER_SIZE_MIN - 4);
          if (r <= 0) { close (fd); return lz_die (71, "Error reading %s", path); }
          hsize = LZ4F_headerSize (hb, LZ4F_HEADER_SIZE_MIN);
          if (!LZ4F_isError (hsize) && hsize > LZ4F_HEADER_SIZE_MIN
              && read_full (fd, hb + LZ4F_HEADER_SIZE_MIN, hsize - LZ4F_HEADER_SIZE_MIN) != (ssize_t) (hsize - LZ4F_HEADER_SIZE_MIN))
            { close (fd); return lz_die (72, "Error reading %s", path); }
          if (!LZ4F_isError (hsize) && !LZ4F_isError (LZ4F_createDecompressionContext (&dc, LZ4F_VERSION)))
            {
              size_t err = LZ4F_getFrameInfo (dc, &fi, hb, &hsize);
              LZ4F_freeDecompressionContext (dc);
              if (!LZ4F_isError (err))
                {
                  if (frames && (last.blockSizeID != fi.blockSizeID || last.blockMode != fi.blockMode))
                    eq_block = 0;
                  fsize = lf_skip_blocks (fd, fi.blockChecksumFlag == LZ4F_blockChecksumEnabled,
                                          fi.contentChecksumFlag == LZ4F_contentChecksumEnabled);
                  if (fsize)
                    {
                      lf_verbose ("    %6llu %14s %5s %8s", frames + 1, lf_names[type], lf_block (&fi, b0),
                              fi.contentChecksumFlag ? "XXH32" : "-");
                      if (fi.contentSize)
                        {
                          lf_verbose (" %20llu %20llu %9.2f%%\n", fsize + hsize, (unsigned long long) fi.contentSize,
                                  (double) (fsize + hsize) / (double) fi.contentSize * 100);
                          content += fi.contentSize;
                        }
                      else
                        {
                          lf_verbose (" %20llu %20s %9s \n", fsize + hsize, "-", "-");
                          all_size = 0;
                        }
                      ok = 1;
                    }
                }
            }
        }
      else
        {
          off_t pos = lseek (fd, 0, SEEK_CUR);
          fflush (stdout);
          lz_say (3, "Stream followed by undecodable data ");
          if (pos != (off_t) -1) lz_say (3, "at position %i ", (int) pos);
          lz_say (3, "\n");
        }
      if (!ok) break;
      last = fi;
      last_type = type;
      frames++;
    }
  close (fd);
  if (!ok)
    {
      lz_say (1, "lz4: %s: File format not recognized \n", path);
      return 1;
    }
  lf_verbose ("\n");
  if (lz_display < 3)
    {
      printf ("%10llu %14s %5s %11s %13s ", frames,
              eq_type ? lf_names[last_type] : "-",
              eq_block ? lf_block (&last, b0) : "-",
              lf_human ((double) st.st_size, b1, sizeof b1),
              all_size ? lf_human ((double) content, b2, sizeof b2) : "-");
      if (all_size)
        printf ("%8.2f%%  %s \n", (double) st.st_size / (double) content * 100, base);
      else
        printf ("%8s   %s\n", "-", base);
    }
  return 0;
}

static int
list_files (const char *const *names, int n)
{
  int i, r;
  if (lz_display < 3)
    printf ("%10s %14s %5s %11s %13s %8s   %s\n",
            "Frames", "Type", "Block", "Compressed", "Uncompressed", "Ratio", "Filename");
  for (i = 0; i < n; i++)
    if ((r = list_one (names[i], i, n)) != 0)
      return r;
  return 0;
}

static int
ends_lz4 (const char *s)
{
  size_t n = strlen (s);
  return n > 4 && !strcmp (s + n - 4, ".lz4");
}

struct lz_paths {
  const char **names;
  size_t count, room, bytes;
};

/* Take a snapshot before creating output files. Follow links to files,
   never links to directories that could lead back into the walk. */
static int
lz_collect (struct lz_paths *p, const char *path, int depth)
{
  struct stat st;
  if (depth > 128 || bos_stopped ()) return -1;
  if (!lstat (path, &st) && S_ISDIR (st.st_mode))
    {
      DIR *dir = opendir (path);
      if (!dir) { lz_say (1, "Cannot open directory '%s': %s\n", path, strerror (errno)); return -1; }
      size_t start = p->count;
      struct dirent *e;
      int error = 0;
      while ((e = readdir (dir)))
        {
          char child[PATH_MAX];
          if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, "..")) continue;
          if (snprintf (child, sizeof child, "%s/%s", path, e->d_name) >= (int) sizeof child
              || lz_collect (p, child, depth + 1))
            { error = -1; break; }
        }
      closedir (dir);
      if (error || depth || start != p->count) return error;
    }
  else if (depth && (stat (path, &st) || !S_ISREG (st.st_mode))) return 0;
  if (p->count == p->room)
    {
      if (p->room >= (1u << 20)) return -1;
      size_t room = p->room ? p->room * 2 : 32;
      const char **names = realloc (p->names, room * sizeof *names);
      if (!names) return -1;
      p->room = room; p->names = names;
    }
  size_t bytes = strlen (path) + 1;
  if (bytes > (64u << 20) - p->bytes || !(p->names[p->count] = strdup (path))) return -1;
  p->bytes += bytes;
  p->count++;
  return 0;
}

/* A decompression benchmark consumes complete frames, including checksums.
   A fixed output buffer also handles frames without a content size. */
static int
lz_bench_decode (LZ4F_dctx *dc, const struct bench_input *b, char *plain, size_t *size)
{
  size_t pos = 0, hint = 0;
  *size = 0;
  while (pos < b->size)
    {
      size_t in = b->size - pos, out = LZ_CHUNK;
      hint = lz_decompress (dc, plain, &out, b->data + pos, &in);
      if (LZ4F_isError (hint) || (!in && !out) || bos_stopped ()) return -1;
      pos += in;
      *size += out;
    }
  return hint ? -1 : 0;
}

static int
lz_bench_group (const struct bench_input *b, int first, int last, unsigned seconds, unsigned block, int decode)
{
  int rc = 1;
  LZ4F_dctx *dc = NULL;
  LZ4_stream_t *fast = NULL;
  LZ4_streamHC_t *hc = NULL;
  if (!b->size) { lz_say (1, "Error 12 : no data to bench\n"); return 12; }
  if (lz_display == 1)
    fprintf (stderr, "bench %s : input %zu bytes, %u seconds, %u KB blocks\n",
             LZ4_versionString (), b->size, seconds, block >> 10);
  if (!block || block > b->largest) block = (unsigned) b->largest;
  int cap = LZ4_compressBound ((int) block);
  char *packed = decode ? NULL : malloc (cap), *plain = malloc (decode ? LZ_CHUNK : block);
  if (lz_dict_size && !decode) { fast = LZ4_createStream (); hc = LZ4_createStreamHC (); }
  if (!plain || (decode ? LZ4F_isError (LZ4F_createDecompressionContext (&dc, LZ4F_VERSION))
                         : !packed || (lz_dict_size && (!fast || !hc))))
    { builtin_error ("out of memory"); goto done; }
  if (first > 12) first = 12;
  if (last > 12) last = 12;
  if (last < first) last = first;
  if (last > first) lz_say (2, "Benchmarking levels from %d to %d\n", first, last);
  for (int level = first; level <= last; level++)
    {
      double enc = 0, dec = 0;
      unsigned long runs = 0;
      size_t bytes, size = b->size;
      if (lz_display >= 2) { lz_blank (); lz_say (2, " |-%-17.17s : %9zu ->\r", b->name, b->size); }
      do
        {
          size_t pos = 0;
          bytes = 0;
          if (decode)
            {
              double start = bos_now_seconds ();
              if (lz_bench_decode (dc, b, plain, &size))
                {
                  fprintf (stderr, "LZ4F_decompress() failed on block 0 of size %zu \nIs input using LZ4 Frame format ? \n", b->size);
                  goto done;
                }
              dec += bos_now_seconds () - start;
              bytes = b->size;
            }
          else for (int i = 0; i < b->count; i++)
            while (pos < b->ends[i])
              {
                int n = (int) (b->ends[i] - pos < block ? b->ends[i] - pos : block);
                double start = bos_now_seconds ();
                int c;
                if (!lz_dict_size) c = legacy_block (b->data + pos, n, packed, cap, level);
                else if (level < 3)
                  {
                    LZ4_loadDict (fast, lz_dict, (int) lz_dict_size);
                    c = LZ4_compress_fast_continue (fast, b->data + pos, packed, n, cap, level < 0 ? -level : 1);
                  }
                else
                  {
                    LZ4_resetStreamHC_fast (hc, level);
                    LZ4_loadDictHC (hc, lz_dict, (int) lz_dict_size);
                    c = LZ4_compress_HC_continue (hc, b->data + pos, packed, n, cap);
                  }
                double mid = bos_now_seconds ();
                if (c <= 0 || LZ4_decompress_safe_usingDict (packed, plain, c, n, lz_dict, (int) lz_dict_size) != n)
                  goto done;
                dec += bos_now_seconds () - mid;
                enc += mid - start;
                if (memcmp (b->data + pos, plain, n) || bos_stopped ()) goto done;
                bytes += c;
                pos += n;
              }
          runs++;
        }
      while (enc + dec < seconds);
      double ratio = bytes ? (double) size / bytes : 0;
      double c = enc ? size / 1e6 * runs / enc : 0, d = dec ? size / 1e6 * runs / dec : 0;
      if (lz_display == 1)
        printf ("-%-2d%12zu (%.3f) %6.2f MB/s %6.1f MB/s  %s \n", level, bytes, ratio, c, d, b->name);
      else if (lz_display >= 2)
        {
          if (!decode) printf (" /-%-17.17s : %9zu -> %9zu (%.3f),%6.1f MB/s\r", b->name, size, bytes, ratio, c);
          printf (" %c-%-17.17s : %9zu -> %9zu (%.3f),%6.1f MB/s,%7.1f MB/s\r%2d#\n",
                  decode ? '/' : '=', b->name, size, bytes, ratio, c, d, level);
        }
    }
  rc = 0;
done:
  if (dc) LZ4F_freeDecompressionContext (dc);
  if (fast) LZ4_freeStream (fast);
  if (hc) LZ4_freeStreamHC (hc);
  free (plain); free (packed);
  return rc;
}

static void
lz_version (FILE *stream)
{
  fprintf (stream, "*** lz4 v%s %zu-bit multithread, by Yann Collet ***\n", LZ4_versionString (), sizeof (void *) * 8);
}

static int
lz_badusage (const char *prog)
{
  if (lz_display >= 1)
    {
      fprintf (stderr, "Incorrect parameters\n");
      fprintf (stderr, "Usage : \n      %s [arg] [input] [output] \n", prog);
      fputs ("\ninput   : a filename \n"
             "          with no FILE, or when FILE is - or stdin, read standard input\n"
             "Arguments : \n"
             " -1     : fast compression (default) \n"
             " -12    : slowest compression level \n"
             " -T#    : use # threads for compression (default:0==auto) \n"
             " -d     : decompression (default for .lz4 extension)\n"
             " -f     : overwrite output without prompting \n"
             " -k     : preserve source files(s)  (default) \n"
             "--rm    : remove source file(s) after successful de/compression \n"
             " -h/-H  : display help/long help and exit \n", stderr);
    }
  return 1;
}

static void
lz_help (const char *prog)
{
  lz_version (stderr);
  fprintf (stderr, "Usage : \n      %s [arg] [input] [output] \n\n", prog);
  fprintf (stderr, "Compress INPUT into the LZ4 frame format, or with -d decompress it. With no\n"
          "OUTPUT, INPUT becomes INPUT.lz4, and INPUT.lz4 decompresses to INPUT; a\n"
          "name ending in .lz4 is decompressed without -d. With no INPUT, or when it\n"
          "is - or stdin, standard input goes to standard output. The input is kept.\n\n");
  fprintf (stderr, " -1 .. -12  compression level; 1 is the default and the fastest, 3 and\n"
          "            above use the high-compression coder, 12 compresses most\n"
          " --fast[=N] faster than level 1 (N is the acceleration)\n"
          " --best     level 12\n"
          " -z         compress, whatever the name\n"
          " -d         decompress (also --decompress, --uncompress)\n"
          " -c         write to standard output (also --stdout); with -d -f,\n"
          "            input that is not LZ4 is copied through\n"
          " -t         decode and check, writing nothing (also --test)\n"
          " --list     show the frames, sizes and ratio of each FILE; with -v,\n"
          "            one line per frame\n"
          " -f         replace an existing output without asking (also --force)\n"
          " -k         keep the input (the default; also --keep)\n"
          " --rm       remove the input once it has been processed\n"
          " -r         recurse through directories (implies -m)\n"
          " -b# -e# -i#  benchmark a range of levels for the given seconds\n"
          " -S         benchmark each named input separately\n"
          " -p         wait for a key before returning\n"
          " --[no-]sparse   skip zero blocks on regular output\n"
          " -m         every operand is an input (also --multiple)\n"
          " -q, -v     less or more output (also --quiet, --verbose)\n"
          " -B4..-B7   block size 64 KiB, 256 KiB, 1 MiB or 4 MiB (the default)\n"
          " -BD, -BI   linked or independent (the default) blocks\n"
          " -BX        add a checksum to each block\n"
          " --no-frame-crc   leave out the content checksum\n"
          " --content-size   record the size of a regular input file\n"
          " --favor-decSpeed favour decoding speed at levels 10..12\n"
          " -l         write the old legacy format\n"
          " -D DICT    compress and decompress with the last 64 KiB of DICT\n"
          "            as a dictionary\n"
          " -T#        workers for modern frames, up to four at a time\n"
          " -h, -H     this help;  -V, --version  the version\n\n"
          "LZ4_CLEVEL in the environment sets the default level.\n");
}

static unsigned
read_uint (const char **pp)
{
  unsigned long v = 0;
  const char *p = *pp;
  while (*p >= '0' && *p <= '9') { v = v * 10 + (unsigned) (*p - '0'); if (v > 1000000000UL) v = 1000000000UL; p++; }
  if (*p == 'K' || *p == 'M')
    {
      v <<= (*p == 'K' ? 10 : 20); p++;
      if (*p == 'i') p++;
      if (*p == 'B') p++;
    }
  *pp = p;
  return v > INT_MAX ? INT_MAX : (unsigned) v;
}

int
bashos_lz4_run (WORD_LIST *list, const char *prog, int personality)
{
  struct lzopt o;
  int mode = OM_AUTO, force_stdout = 0, force_flag = 0, multiple = 0, all_files = 0;
  int nin = 0, i, status = 0, recursive = 0, benchmark = 0, last = 0;
  int pause = 0, separate = 0;
  unsigned seconds = 3, block = 0;
  struct lz_paths paths = { 0 };
  const char *input = NULL, *output = NULL, *dict_name = NULL;
  char *dyn = NULL, *ev;
  const char **inputs;
  WORD_LIST *l;

  memset (&o, 0, sizeof o);
  o.level = 1; o.block_id = 7; o.stream_ck = 1;
  lz_display = 2; lz_fatal = 0; lz_updated = 0;
  lz_dict = NULL; lz_dict_size = 0; lz_cdict = NULL;
  if ((ev = get_string_value ("LZ4_CLEVEL")))
    {
      if (*ev >= '0' && *ev <= '9') { const char *p = ev; o.level = (int) read_uint (&p); }
      else fprintf (stderr, "Ignore environment variable setting LZ4_CLEVEL=%s: not a valid unsigned value \n", ev);
    }
  if ((ev = get_string_value ("LZ4_NBWORKERS")))
    {
      if (*ev >= '0' && *ev <= '9') { const char *p = ev; o.threads = read_uint (&p); }
      else fprintf (stderr, "Ignore environment variable setting LZ4_NBWORKERS=%s: not a valid unsigned value \n", ev);
    }
  for (l = list, i = 0; l; l = l->next) i++;
  inputs = calloc ((size_t) i + 1, sizeof *inputs);
  if (!inputs) { builtin_error ("out of memory"); return EXECUTION_FAILURE; }
  inputs[0] = LZ_STDIN;

  if (personality == 2)  /* lz4cat */
    {
      mode = OM_DECOMPRESS; o.overwrite = 1; o.pass_through = 1;
      force_stdout = 1; output = LZ_STDOUT; lz_display = 1; multiple = 1;
    }
  else if (personality == 1)  /* unlz4 */
    mode = OM_DECOMPRESS;

  for (l = list; l; l = l->next)
    {
      const char *a = l->word->word;
      if (!all_files && a[0] == '-')
        {
          if (personality == 3)  /* lz4c keeps the options of its first versions */
            {
              if (!strcmp (a, "-c0")) { o.level = 0; continue; }
              if (!strcmp (a, "-c1")) { o.level = 9; continue; }
              if (!strcmp (a, "-c2") || !strcmp (a, "-hc")) { o.level = 12; continue; }
              if (!strcmp (a, "-y")) { o.overwrite = 1; continue; }
            }
          if (a[1] == 0)
            {
              if (!input) input = LZ_STDIN; else output = LZ_STDOUT;
              continue;
            }
          if (a[1] == '-')
            {
              if (!strcmp (a, "--")) { all_files = 1; continue; }
              if (!strcmp (a, "--compress")) { mode = OM_COMPRESS; continue; }
              if (!strcmp (a, "--decompress") || !strcmp (a, "--uncompress")) { mode = OM_DECOMPRESS; continue; }
              if (!strcmp (a, "--multiple")) { multiple = 1; continue; }
              if (!strcmp (a, "--test")) { mode = OM_TEST; continue; }
              if (!strcmp (a, "--list")) { mode = OM_LIST; multiple = 1; continue; }
              if (!strcmp (a, "--force")) { o.overwrite = 1; continue; }
              if (!strcmp (a, "--no-force")) { o.overwrite = 0; continue; }
              if (!strcmp (a, "--stdout") || !strcmp (a, "--to-stdout")) { force_stdout = 1; output = LZ_STDOUT; continue; }
              if (!strcmp (a, "--frame-crc")) { o.stream_ck = 1; continue; }
              if (!strcmp (a, "--no-frame-crc")) { o.stream_ck = 0; continue; }
              if (!strcmp (a, "--no-crc")) { o.stream_ck = 0; o.block_ck = 0; continue; }
              if (!strcmp (a, "--content-size")) { o.content_size = 1; continue; }
              if (!strcmp (a, "--no-content-size")) { o.content_size = 0; continue; }
              if (!strcmp (a, "--sparse")) { o.sparse = 1; continue; }
              if (!strcmp (a, "--no-sparse")) { o.sparse = -1; continue; }
              if (!strcmp (a, "--favor-decSpeed")) { o.favor_dec = 1; continue; }
              if (!strcmp (a, "--verbose")) { lz_display++; continue; }
              if (!strcmp (a, "--quiet")) { if (lz_display) lz_display--; continue; }
              if (!strcmp (a, "--version")) { lz_version (stdout); goto out; }
              if (!strcmp (a, "--help")) { lz_help (prog); goto out; }
              if (!strcmp (a, "--keep")) { o.remove = 0; continue; }
              if (!strcmp (a, "--rm")) { o.remove = 1; continue; }
              if (!strcmp (a, "--best")) { o.level = LZ4HC_CLEVEL_MAX; continue; }
              if (!strncmp (a, "--threads", 9) && (a[9] == '=' || a[9] == 0))
                {
                  const char *p;
                  if (a[9]) p = a + 10;
                  else if (l->next) { l = l->next; p = l->word->word; }
                  else { status = lz_badusage (prog); goto out; }
                  o.threads = read_uint (&p);
                  continue;
                }
              if (!strncmp (a, "--fast", 6))
                {
                  const char *p = a + 6;
                  if (*p == '=')
                    {
                      unsigned v; p++; v = read_uint (&p);
                      if (!v || v > INT_MAX) { status = lz_badusage (prog); goto out; }
                      o.level = -(int) v;
                    }
                  else if (*p) { status = lz_badusage (prog); goto out; }
                  else o.level = -1;
                  continue;
                }
              /* Like the reference program, an unknown long option falls
                 through to the short-option loop, which rejects '-'. */
            }
          for (const char *p = a + 1; *p; p++)
            {
              if (*p >= '0' && *p <= '9') { o.level = (int) read_uint (&p); p--; continue; }
              switch (*p)
                {
                case 'V': lz_version (stdout); goto out;
                case 'h': case 'H': lz_help (prog); goto out;
                case 'e': p++; last = (int) read_uint (&p); p--; break;
                case 'z': mode = OM_COMPRESS; break;
                case 'T': p++; o.threads = read_uint (&p); p--; break;
                case 'l': o.legacy = 1; break;
                case 'd': mode = OM_DECOMPRESS; break;
                case 'c': force_stdout = 1; output = LZ_STDOUT; o.pass_through = 1; break;
                case 't': mode = OM_TEST; break;
                case 'f': force_flag = 1; o.overwrite = 1; break;
                case 'v': lz_display++; break;
                case 'q': if (lz_display) lz_display--; break;
                case 'k': o.remove = 0; break;
                case 'B':
                  while (p[1])
                    {
                      if (p[1] == 'D') { o.linked = 1; p++; }
                      else if (p[1] == 'I') { o.linked = 0; p++; }
                      else if (p[1] == 'X') { o.block_ck = 1; p++; }
                      else if (p[1] >= '0' && p[1] <= '9')
                        {
                          unsigned b; p++; b = read_uint (&p); p--;
                          if (b >= 4 && b <= 7)
                            { o.block_id = (int) b; block = 1u << (2 * b + 8); }
                          else if (b >= 32)
                            {
                              block = b > LZ_CHUNK ? LZ_CHUNK : b;
                              o.block_id = 4;
                              while (block > (1u << (2 * o.block_id + 8))) o.block_id++;
                            }
                          else { status = lz_badusage (prog); goto out; }
                          if (block < 1024) lz_say (2, "using blocks of size %u bytes \n", block);
                          else lz_say (2, "using blocks of size %u KB \n", block >> 10);
                        }
                      else break;
                    }
                  break;
                case 'r': recursive = multiple = 1; break;
                case 'm': multiple = 1; break;
                case 'D':
                  /* -D DICT or -DDICT: the rest of the word, or the next. */
                  if (p[1]) dict_name = p + 1;
                  else if (l->next) { l = l->next; dict_name = l->word->word; }
                  else { status = lz_badusage (prog); goto out; }
                  p += strlen (p) - 1;
                  break;
                case 'b': benchmark = multiple = 1; break;
                case 'S': separate = 1; break;
                case 'i': p++; seconds = read_uint (&p); p--; break;
                case 'p': pause = 1; break;
                default: status = lz_badusage (prog); goto out;
                }
            }
          continue;
        }
      if (multiple) { inputs[nin++] = a; continue; }
      if (!input) { input = a; continue; }
      if (!output) { output = a; continue; }
      if (lz_display >= 1)
        fprintf (stderr, "%s : %s won't be used ! Do you want multiple input files (-m) ? \n",
                 force_flag ? "Warning" : "Error", a);
      if (!force_flag) { status = 1; goto out; }
    }

  if (lz_display >= 3)
    lz_version (stderr);
  if (recursive && nin)
    {
      for (i = 0; i < nin; i++)
        if (lz_collect (&paths, inputs[i], 0))
          { status = 1; goto out; }
      free (inputs); inputs = paths.names;
      nin = (int) paths.count;
      if (!nin) goto out;
    }
  if (!o.threads)
    {
      long cpus = sysconf (_SC_NPROCESSORS_ONLN);
      o.threads = cpus > 4 ? 4 : cpus > 1 ? (unsigned) cpus - 1 : 1;
    }
  if (benchmark)
    {
      int decode = mode == OM_DECOMPRESS;
      if (dict_name)
        {
          struct stat st;
          if (stat (dict_name, &st))
            { lz_say (1, "Error 25 : Dictionary error : could not stat dictionary file\n"); status = 25; goto out; }
          if (lz_load_dict (dict_name) < 0) { status = lz_fatal; goto out; }
        }
      if (decode) lz_say (2, "Benchmark Decompression of LZ4 Frame + Checksum when present \n");
      if (!last) last = o.level;
      int count = separate && nin ? 1 : nin;
      for (i = 0; i < (separate && nin ? nin : 1) && !status; i++)
        {
          struct bench_input b = { 0 };
          const char *failed;
          if (bench_load (&b, inputs + i, count, 50, 0, &failed))
            { lz_say (1, "Error 10 : impossible to open file %s\n", failed); status = 10; }
          else status = lz_bench_group (&b, o.level, last, seconds, block, decode);
          bench_release (&b);
        }
      goto out;
    }
  if (multiple) input = inputs[0];
  if (mode == OM_TEST) { o.test = 1; output = LZ_NULL; mode = OM_DECOMPRESS; }
  if (!input) input = LZ_STDIN;
  if (is_stdin (input) && isatty (0))
    {
      if (lz_display >= 1) fprintf (stderr, "refusing to read from a console\n");
      status = 1; goto out;
    }
  if (mode == OM_LIST)
    {
      /* Standard input is not listed: with no FILE only the heading. */
      if (multiple && lz_display == 2) lz_display = 1;
      status = list_files (inputs, nin);
      if (status < 0) status = lz_fatal;
      goto out;
    }
  if (is_stdin (input) && !output) output = LZ_STDOUT;
  if (!output && !multiple)
    {
      if (mode == OM_AUTO) mode = ends_lz4 (input) ? OM_DECOMPRESS : OM_COMPRESS;
      if (mode == OM_COMPRESS)
        {
          dyn = xmalloc (strlen (input) + 5);
          strcpy (dyn, input); strcat (dyn, ".lz4");
          output = dyn;
          lz_say (2, "Compressed filename will be : %s \n", output);
        }
      else
        {
          if (!ends_lz4 (input))
            {
              lz_say (1, "Cannot determine an output filename \n");
              status = lz_badusage (prog); goto out;
            }
          dyn = savestring (input);
          dyn[strlen (dyn) - 4] = 0;
          output = dyn;
          lz_say (2, "Decoding file %s \n", output);
        }
    }
  if (!output) output = "*\\dummy^!//";
  if (is_stdout (output) && isatty (1) && !force_stdout)
    {
      if (lz_display >= 1) fprintf (stderr, "refusing to write to console without -c \n");
      status = 1; goto out;
    }
  if (is_stdout (output) && lz_display == 2) lz_display = 1;
  if (multiple && lz_display == 2) lz_display = 1;
  if (mode == OM_AUTO) mode = ends_lz4 (input) ? OM_DECOMPRESS : OM_COMPRESS;
  if (nin == 0) multiple = 0;
  /* The dictionary is read before any input or output is opened. */
  if (dict_name && lz_load_dict (dict_name) < 0) { status = lz_fatal; goto out; }

  if (mode == OM_DECOMPRESS)
    {
      if (multiple)
        {
          int bad = 0;
          for (i = 0; i < nin && !lz_fatal; i++)
            {
              const char *f = inputs[i];
              int r;
              if (is_stdout (output) || is_null (output))
                {
                  int out = is_stdout (output) ? 1 : lz_private_fd (open (LZ_NULL, O_WRONLY));
                  r = decompress_src (f, out, &o);
                  if (out > 1 && close (out) && !r) r = lz_die (70, "Write error : cannot write decoded block");
                  if (!r && o.remove && !is_stdin (f) && unlink (f))
                    r = lz_die (45, "Remove error : %s: %s", f, strerror (errno));
                }
              else if (!ends_lz4 (f))
                {
                  lz_say (1, "File extension doesn't match expected LZ4_EXTENSION (%4s); will not process file: %s\n", ".lz4", f);
                  r = 1;
                }
              else
                {
                  char *d = savestring (f);
                  d[strlen (d) - 4] = 0;
                  r = decompress_one (f, d, &o);
                  free (d);
                }
              if (r > 0) bad += r;
            }
          status = bad;
        }
      else
        {
          int r = decompress_one (input, output, &o);
          status = r > 0 ? r : 0;
        }
    }
  else if (multiple)
    {
      int bad = 0;
      for (i = 0; i < nin && !lz_fatal; i++)
        {
          int r;
          if (is_stdout (output))
            r = compress_one (inputs[i], LZ_STDOUT, &o);
          else
            {
              char *d = xmalloc (strlen (inputs[i]) + 5);
              strcpy (d, inputs[i]); strcat (d, ".lz4");
              r = compress_one (inputs[i], d, &o);
              free (d);
            }
          if (r > 0) bad += r;
        }
      status = bad;
    }
  else
    {
      int r = compress_one (input, output, &o);
      status = r > 0 ? r : 0;
    }
  if (lz_fatal) status = lz_fatal;

out:
  if (fflush (stdout) == EOF && !status) status = 1;
  if (lz_cdict) LZ4F_freeCDict (lz_cdict);
  free (lz_dict);
  lz_dict = NULL; lz_dict_size = 0; lz_cdict = NULL;
  free (dyn);
  for (size_t k = 0; k < paths.count; k++) free ((void *) paths.names[k]);
  if (paths.names != inputs) free (paths.names);
  free (inputs);
  if (pause && status <= 1)
    {
      char c;
      fputs ("Press enter to continue...\n", stderr);
      while (read (0, &c, 1) < 0 && errno == EINTR && !bos_stopped ()) continue;
    }
  return status;
}

int
lz4_builtin (WORD_LIST *list)
{
  return bashos_lz4_run (list, "lz4", 0);
}

char *lz4_doc[] = {
  "Compress or decompress files in the LZ4 frame format.",
  "",
  "The first operand is the input and the second the output. With no",
  "output, FILE becomes FILE.lz4 and FILE.lz4 becomes FILE; with -m every",
  "operand is an input. \"-\" or no input reads standard input and writes",
  "standard output. Inputs are kept unless --rm; an existing output is",
  "replaced only after a yes, or with -f. lz4 -h lists the options.",
  "",
  "Exit status: 0; 1 for a file that failed, or with -m the number of",
  "such files; or the reference program's error number for a fatal error.",
  (char *)NULL
};

struct builtin lz4_struct = {
  "lz4", lz4_builtin, BUILTIN_ENABLED, lz4_doc, "lz4 [arg] [input] [output]", 0
};
