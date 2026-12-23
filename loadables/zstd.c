/* SPDX-License-Identifier: MIT */
/* zstd.c — zstd(1) as a bash builtin, using the linked libzstd.
 *
 * The linked library also works in a fully static executable. An explicit
 * BASHOS_ZSTD_LIB override loads a compatible library with dlopen/dlsym;
 * an unavailable override fails without affecting the shell. Files
 * stream through fixed-size buffers. Decoder windows are limited to 128 MiB
 * unless -M/--memory or --long names another limit;
 * named output is published atomically only after the entire stream succeeds.
 *
 *   zstd [-1..-19] [-d|-t|-l] [-c] [-f] [-k] [--rm] [-r] [-q] [-o OUT] FILE...
 *   zstdcat [FILE...]                   = zstd -dcf  (loadables/zstdcat.c)
 *
 * The subset of zstd(1) a script uses, with zstd(1)'s semantics: the source
 * is kept unless --rm; an existing target is overwritten only with -f or a yes;
 * FILE.zst is the target of FILE and FILE that of FILE.zst; "-" is stdin to
 * stdout; -c writes to stdout; -o names the target of a single input; the
 * target gets the source's mode and mtime. Exit 0, or 1 if any file failed;
 * 11 or 31 for the errors zstd(1) stops on.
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
#include <dlfcn.h>
#define ZSTD_STATIC_LINKING_ONLY       /* ZSTD_DCtx_setMaxWindowSize */
#include <zstd.h>
#include <zdict.h>
#include <zlib.h>
#include <lzma.h>
/* The standalone harnesses compile from the source tree, even after a
   small build that did not stage the LZ4 helper. */
#if __has_include ("_lz4/lz4frame.h")
# include "_lz4/lz4frame.h"
#else
# include "_lz4_lz4frame.h"
#endif
#include <limits.h>
#include <stdint.h>
#include <sys/stat.h>
#include <dirent.h>
#include <time.h>
#include "loadables.h"
#include "utility-signal.h"
#include "temp-files.h"

extern char *this_command_name;

#define ZS_CHUNK (128 * 1024)
#define ZS_WINDOW_LOG_MAX 27
#define ZS_DEFAULT_LEVEL 3

/* Use the linked library by default, including in static executables. */
typedef ZSTD_inBuffer zs_inbuf;
typedef ZSTD_outBuffer zs_outbuf;
typedef ZSTD_DStream zs_dstream;
static struct {
  void *handle;
  int loaded;
  ZSTD_CStream *(*createCStream) (void);
  size_t (*initCStream) (ZSTD_CStream *, int);
  size_t (*compressStream) (ZSTD_CStream *, zs_outbuf *, zs_inbuf *);
  size_t (*endStream) (ZSTD_CStream *, zs_outbuf *);
  size_t (*freeCStream) (ZSTD_CStream *);
  unsigned (*isError) (size_t);
  const char *(*getErrorName) (size_t);
  zs_dstream *(*createDStream) (void);
  size_t (*initDStream) (zs_dstream *);
  size_t (*decompressStream) (zs_dstream *, zs_outbuf *, zs_inbuf *);
  size_t (*freeDStream) (zs_dstream *);
  size_t (*DCtx_setParameter) (ZSTD_DCtx *, ZSTD_dParameter, int);
  size_t (*DCtx_setMaxWindowSize) (ZSTD_DCtx *, size_t);   /* optional in an override */
  size_t (*CCtx_setParameter) (ZSTD_CCtx *, ZSTD_cParameter, int);
  size_t (*CCtx_setPledgedSrcSize) (ZSTD_CCtx *, unsigned long long);
  size_t (*findFrameCompressedSize) (const void *, size_t);
  unsigned long long (*getFrameContentSize) (const void *, size_t);
  /* Dictionaries (-D, --train) and --patch-from; optional in an override. */
  size_t (*CCtx_loadDictionary) (ZSTD_CCtx *, const void *, size_t);
  size_t (*DCtx_loadDictionary) (ZSTD_DCtx *, const void *, size_t);
  size_t (*CCtx_refPrefix) (ZSTD_CCtx *, const void *, size_t);
  size_t (*DCtx_refPrefix) (ZSTD_DCtx *, const void *, size_t);
  size_t (*trainFromBuffer) (void *, size_t, const void *, const size_t *, unsigned);
  unsigned (*zdictIsError) (size_t);
  const char *(*zdictErrorName) (size_t);
  /* --show-default-cparams; optional in an override. */
  ZSTD_compressionParameters (*getCParams) (int, unsigned long long, size_t);
} zs;

/* -D FILE or --patch-from=FILE: the dictionary (or reference) every
   stream uses; zs_prefix when it is a --patch-from reference. */
static unsigned char *zs_dict;
static size_t zs_dict_size;
static int zs_prefix;

/* -M/--memory=LIMIT: the largest window the decoder takes, in bytes; 0 for
   the default, which --long=N sets to 2^N as zstd does (r81-a3-008). */
static unsigned zs_memlimit;
#define ZS_MEMLIMIT() (zs_memlimit ? zs_memlimit : 1u << ZS_WINDOW_LOG_MAX)

/* Compression tuning (r82-a3-001): --long[=N] turns on long-distance
   matching with a 2^N window, and --zstd=wlog=N,... sets libzstd's
   advanced parameters, which win over --long's window as in zstd. */
static int zs_ldm;
static unsigned zs_ldm_log;
static struct { ZSTD_cParameter p; int v; } zs_cpar[16];
static int zs_ncpar;
static unsigned zs_cwlog;           /* the window log asked for, or 0 */
static int zs_no_dictid;            /* --no-dictID: frames omit the dictionary ID */
/* zstd's display level: 2 by default, -q lowers it and -v raises it. An
   error zstd exits on ("zstd: error N : ...") is shown from level 1. */
static int zs_display = 2;
/* The completion summary (r99-a6-015): the bytes zs_stream last read and
   wrote, the run's totals, and how many inputs the run has. */
static unsigned long long zs_last_in, zs_last_out, zs_tot_in, zs_tot_out;
static int zs_tot_files, zs_nfiles, zs_passed;
static int zs_progress, zs_current, zs_pause;
static double zs_next_update;

/* The files of this run: the operands, less the symbolic links zstd skips
   and with -r the files below each directory. */
static char **zs_names;
static int zs_nnames, zs_names_size;
static int zs_stdin_input;          /* standard input is one of them */

/* A message of zstd's own, which -qq silences. */
#define ZS_ERR(...) do { if (zs_display >= 1) fprintf (stderr, "zstd: " __VA_ARGS__); } while (0)

/* Standard streams as zstd names them. */
#define ZS_STDIN "/*stdin*\\"
#define ZS_STDOUT "/*stdout*\\"
/* A dash before -- denotes stdin. File lists and -- may name a file
   literally called "-", so identify stdin by pointer. */
static char zs_stdin_arg[] = ZS_STDIN;

/* The window size a zstd frame header declares, as ZSTD_getFrameHeader
   reports it; 0 when H (N bytes) is not a whole zstd frame header. */
static unsigned long long
zs_header_window (const unsigned char *h, size_t n)
{
  static const unsigned char did[4] = { 0, 1, 2, 4 }, fcs[4] = { 0, 2, 4, 8 };
  unsigned fhd, single; size_t pos, fsize; unsigned long long v = 0;
  if (n < 6 || h[0] != 0x28 || h[1] != 0xb5 || h[2] != 0x2f || h[3] != 0xfd) return 0;
  fhd = h[4]; single = (fhd >> 5) & 1;
  if (!single)
    {
      unsigned long long base = 1ull << (10 + (h[5] >> 3));
      return base + (base >> 3) * (h[5] & 7);
    }
  pos = 5 + did[fhd & 3];
  fsize = (fhd >> 6) ? fcs[fhd >> 6] : 1;
  if (pos + fsize > n) return 0;
  for (size_t i = fsize; i-- > 0;) v = v << 8 | h[pos + i];
  return fsize == 2 ? v + 256 : v;
}

static int
zs_load (void)
{
  const char *lib, *err; void *h;
  if (zs.loaded) return 0;
  lib = getenv ("BASHOS_ZSTD_LIB");             /* an override, and how the tests simulate absence */
  if (lib == NULL || *lib == 0)
    {
      zs.createCStream = ZSTD_createCStream;
      zs.initCStream = ZSTD_initCStream;
      zs.compressStream = ZSTD_compressStream;
      zs.endStream = ZSTD_endStream;
      zs.freeCStream = ZSTD_freeCStream;
      zs.isError = ZSTD_isError;
      zs.getErrorName = ZSTD_getErrorName;
      zs.createDStream = ZSTD_createDStream;
      zs.initDStream = ZSTD_initDStream;
      zs.decompressStream = ZSTD_decompressStream;
      zs.freeDStream = ZSTD_freeDStream;
      zs.DCtx_setParameter = ZSTD_DCtx_setParameter;
      zs.DCtx_setMaxWindowSize = ZSTD_DCtx_setMaxWindowSize;
      zs.CCtx_setParameter = ZSTD_CCtx_setParameter;
      zs.CCtx_setPledgedSrcSize = ZSTD_CCtx_setPledgedSrcSize;
      zs.findFrameCompressedSize = ZSTD_findFrameCompressedSize;
      zs.getFrameContentSize = ZSTD_getFrameContentSize;
      zs.CCtx_loadDictionary = ZSTD_CCtx_loadDictionary;
      zs.DCtx_loadDictionary = ZSTD_DCtx_loadDictionary;
      zs.CCtx_refPrefix = ZSTD_CCtx_refPrefix;
      zs.DCtx_refPrefix = ZSTD_DCtx_refPrefix;
      zs.trainFromBuffer = ZDICT_trainFromBuffer;
      zs.zdictIsError = ZDICT_isError;
      zs.zdictErrorName = ZDICT_getErrorName;
      zs.getCParams = ZSTD_getCParams;
      zs.loaded = 1;
      return 0;
    }
  h = dlopen (lib, RTLD_NOW | RTLD_LOCAL);
  if (h == NULL)
    {
      err = dlerror ();
      builtin_error ("%s: not available (%s); zstd needs libzstd at run time", lib, err ? err : "dlopen failed");
      return -1;
    }
#define ZS_SYM(field, name) do { *(void **) &zs.field = dlsym (h, name); \
    if (zs.field == NULL) { builtin_error ("%s: %s missing from the library", lib, name); dlclose (h); return -1; } } while (0)
  ZS_SYM (createCStream, "ZSTD_createCStream");
  ZS_SYM (initCStream, "ZSTD_initCStream");
  ZS_SYM (compressStream, "ZSTD_compressStream");
  ZS_SYM (endStream, "ZSTD_endStream");
  ZS_SYM (freeCStream, "ZSTD_freeCStream");
  ZS_SYM (isError, "ZSTD_isError");
  ZS_SYM (getErrorName, "ZSTD_getErrorName");
  ZS_SYM (createDStream, "ZSTD_createDStream");
  ZS_SYM (initDStream, "ZSTD_initDStream");
  ZS_SYM (decompressStream, "ZSTD_decompressStream");
  ZS_SYM (freeDStream, "ZSTD_freeDStream");
  ZS_SYM (DCtx_setParameter, "ZSTD_DCtx_setParameter");
  ZS_SYM (CCtx_setParameter, "ZSTD_CCtx_setParameter");
  ZS_SYM (CCtx_setPledgedSrcSize, "ZSTD_CCtx_setPledgedSrcSize");
  ZS_SYM (findFrameCompressedSize, "ZSTD_findFrameCompressedSize");
  ZS_SYM (getFrameContentSize, "ZSTD_getFrameContentSize");
#undef ZS_SYM
  *(void **) &zs.DCtx_setMaxWindowSize = dlsym (h, "ZSTD_DCtx_setMaxWindowSize");
  *(void **) &zs.CCtx_loadDictionary = dlsym (h, "ZSTD_CCtx_loadDictionary");
  *(void **) &zs.DCtx_loadDictionary = dlsym (h, "ZSTD_DCtx_loadDictionary");
  *(void **) &zs.CCtx_refPrefix = dlsym (h, "ZSTD_CCtx_refPrefix");
  *(void **) &zs.DCtx_refPrefix = dlsym (h, "ZSTD_DCtx_refPrefix");
  *(void **) &zs.trainFromBuffer = dlsym (h, "ZDICT_trainFromBuffer");
  *(void **) &zs.zdictIsError = dlsym (h, "ZDICT_isError");
  *(void **) &zs.zdictErrorName = dlsym (h, "ZDICT_getErrorName");
  *(void **) &zs.getCParams = dlsym (h, "ZSTD_getCParams");
  zs.handle = h;
  zs.loaded = 1;
  return 0;
}

/* Returns 0, -1, or -70: zstd ends with its error 70 when it cannot write a
   block, but only fails the file when the last, small write is refused. */
static int
zs_write_all (int fd, const unsigned char *b, size_t n, const char *name)
{
  int small = n < 4096;
  while (n)
    {
      ssize_t w = write (fd, b, n);
      if (w < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
      if (w <= 0)
        {
          const char *why = strerror (w == 0 ? EIO : errno);
          if (small) { ZS_ERR ("%s: %s \n", name, why); return -1; }
          ZS_ERR ("error 70 : Write error : cannot write block : %s \n", why);
          return -70;
        }
      b += w; n -= (size_t) w;
    }
  return 0;
}

/* Keep holes pending until the next nonzero data. A final seek alone
   cannot extend a regular file, so store the last zero explicitly. */
struct zs_sparse {
  int enabled;
  uint64_t skip;
};

static int
zs_sparse_end (struct zs_sparse *s, int fd, const char *name)
{
  if (!s->skip) return 0;
  if (s->skip > INT64_MAX || lseek (fd, (off_t) (s->skip - 1), SEEK_CUR) < 0)
    { ZS_ERR ("error 69 : Final skip error (sparse file support) \n"); return -69; }
  s->skip = 0;
  return zs_write_all (fd, (const unsigned char *) "", 1, name);
}

static int
zs_store (struct zs_sparse *s, int fd, const unsigned char *data, size_t n, const char *name)
{
  static const unsigned char zero[4096];
  if (!s->enabled) return zs_write_all (fd, data, n, name);
  size_t start = 0;
  for (size_t pos = 0; pos < n;)
    {
      size_t block = n - pos < sizeof zero ? n - pos : sizeof zero;
      if (!memcmp (data + pos, zero, block))
        {
          if (pos > start)
            {
              int rc = zs_write_all (fd, data + start, pos - start, name);
              if (rc) return rc;
            }
          s->skip += block;
          start = pos + block;
        }
      else if (pos == start)
        {
          if (s->skip > INT64_MAX || lseek (fd, (off_t) s->skip, SEEK_CUR) < 0)
            { ZS_ERR ("error 92 : Sparse skip error ; try --no-sparse \n"); return -92; }
          s->skip = 0;
        }
      pos += block;
    }
  return start < n ? zs_write_all (fd, data + start, n - start, name) : 0;
}

/* Fixed input/output buffers plus libzstd's level-dependent context/window.
   Never allocate from a file size or a frame's declared content size. */
static int
zs_frame_magic (const unsigned char *p)
{
  return (p[0] == 0x28 && p[1] == 0xb5 && p[2] == 0x2f && p[3] == 0xfd)
         || ((p[0] & 0xf0) == 0x50 && p[1] == 0x2a && p[2] == 0x4d && p[3] == 0x18);
}

/* The window log that covers SIZE bytes (at least zstd's default 27). */
static int
zs_window_log (size_t size)
{
  int log = 10;
  while (log < 30 && ((size_t) 1 << log) < size) log++;
  return log < ZS_WINDOW_LOG_MAX ? ZS_WINDOW_LOG_MAX : log;
}

/* FILE read whole into a malloc'd buffer. Returns 0, or -1 after a message. */
static int
zs_slurp (const char *name, unsigned char **buf, size_t *len)
{
  size_t cap = 0; int fd = open (name, O_RDONLY);
  *buf = NULL; *len = 0;
  if (fd < 0) { builtin_error ("%s: %s", name, strerror (errno)); return -1; }
  for (;;)
    {
      ssize_t n;
      if (*len == cap)
        {
          unsigned char *nb = realloc (*buf, cap = cap ? cap * 2 : ZS_CHUNK);
          if (!nb) { builtin_error ("%s: out of memory", name); break; }
          *buf = nb;
        }
      n = read (fd, *buf + *len, cap - *len);
      if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
      if (n < 0) { builtin_error ("%s: read: %s", name, strerror (errno)); break; }
      if (n == 0) { close (fd); return 0; }
      *len += (size_t) n;
    }
  close (fd); free (*buf); *buf = NULL;
  return -1;
}

/* --train FILE...: a dictionary from the sample files, written to OUT. */
static int
zs_train (const char *out, size_t maxdict, int quiet)
{
  unsigned char *all = NULL, *dict = NULL; size_t total = 0, *sizes = NULL; unsigned n = 0; int rc = EXECUTION_FAILURE;
  if (!zs.trainFromBuffer) { builtin_error ("dictionary training is not in this zstd library"); return rc; }
  for (int f = 0; f < zs_nnames; f++)
    {
      unsigned char *b; size_t len;
      if (zs_slurp (zs_names[f], &b, &len) < 0) goto done;
      unsigned char *na = realloc (all, total + len + 1);
      size_t *ns = realloc (sizes, (n + 1) * sizeof *sizes);
      if (!na || !ns) { free (b); free (na ? na : all); free (ns ? ns : sizes); all = NULL; sizes = NULL; builtin_error ("out of memory"); goto done; }
      all = na; sizes = ns;
      if (len) memcpy (all + total, b, len);
      free (b);
      total += len; sizes[n++] = len;
    }
  if (!n) { builtin_error ("--train needs sample files"); goto done; }
  if (!(dict = malloc (maxdict))) { builtin_error ("out of memory"); goto done; }
  size_t r = zs.trainFromBuffer (dict, maxdict, all, sizes, n);
  if (zs.zdictIsError (r)) { builtin_error ("dictionary training failed: %s", zs.zdictErrorName (r)); goto done; }
  int fd = open (out, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (fd < 0) { builtin_error ("%s: %s", out, strerror (errno)); goto done; }
  if (zs_write_all (fd, dict, r, out) < 0) { close (fd); goto done; }
  if (close (fd) < 0) { builtin_error ("%s: %s", out, strerror (errno)); goto done; }
  if (!quiet) fprintf (stderr, "Save dictionary of size %zu into file %s \n", r, out);
  rc = EXECUTION_SUCCESS;
done:
  free (all); free (sizes); free (dict);
  return rc;
}

/* --long and --zstd= settings on a compression context. */
static size_t
zs_set_cparams (ZSTD_CCtx *cs)
{
  size_t r = 0;
  if (zs_ldm)
    {
      r = zs.CCtx_setParameter (cs, ZSTD_c_enableLongDistanceMatching, 1);
      if (!zs.isError (r)) r = zs.CCtx_setParameter (cs, ZSTD_c_windowLog, (int) zs_ldm_log);
    }
  for (int i = 0; i < zs_ncpar && !zs.isError (r); i++)
    r = zs.CCtx_setParameter (cs, zs_cpar[i].p, zs_cpar[i].v);
  return r;
}

/* --zstd=NAME=N[,NAME=N...]: as zstd, a 0 leaves that parameter at the
   level's default. Returns 0, or -1 after zstd's message. */
static int
zs_parse_cparams (const char *arg)
{
  static const struct { const char *name, *abbr; ZSTD_cParameter p; } keys[] = {
    { "windowLog", "wlog", ZSTD_c_windowLog }, { "chainLog", "clog", ZSTD_c_chainLog },
    { "hashLog", "hlog", ZSTD_c_hashLog }, { "searchLog", "slog", ZSTD_c_searchLog },
    { "minMatch", "mml", ZSTD_c_minMatch }, { "targetLength", "tlen", ZSTD_c_targetLength },
    { "strategy", "strat", ZSTD_c_strategy }, { "overlapLog", "ovlog", ZSTD_c_overlapLog },
    { "ldmHashLog", "lhlog", ZSTD_c_ldmHashLog }, { "ldmMinMatch", "lmml", ZSTD_c_ldmMinMatch },
    { "ldmBucketSizeLog", "lblog", ZSTD_c_ldmBucketSizeLog },
    { "ldmHashRateLog", "lhrlog", ZSTD_c_ldmHashRateLog },
  };
  const char *s = arg + 7;            /* past "--zstd=" */
  for (;;)
    {
      size_t k, n = 0; unsigned long long v = 0;
      for (k = 0; k < sizeof keys / sizeof *keys; k++)
        {
          n = strlen (keys[k].name);
          if (!strncmp (s, keys[k].name, n) && s[n] == '=') break;
          n = strlen (keys[k].abbr);
          if (!strncmp (s, keys[k].abbr, n) && s[n] == '=') break;
        }
      if (k == sizeof keys / sizeof *keys) goto bad;
      for (s += n + 1; *s >= '0' && *s <= '9'; s++)
        if ((v = v * 10 + (unsigned) (*s - '0')) > UINT_MAX) goto big;
      if (*s == 'K' || *s == 'M')
        {
          v <<= *s++ == 'K' ? 10 : 20;
          if (v > UINT_MAX) goto big;
          if (*s == 'i') s++;
          if (*s == 'B') s++;
        }
      if (v > INT_MAX)
        {
          fprintf (stderr, "zstd: error 11 : Parameter is out of bound \n");
          return -11;
        }
      if (v)
        {
          int i;
          for (i = 0; i < zs_ncpar && zs_cpar[i].p != keys[k].p; i++)
            ;
          if (i == zs_ncpar) zs_ncpar++;
          zs_cpar[i].p = keys[k].p; zs_cpar[i].v = (int) v;
          if (keys[k].p == ZSTD_c_windowLog) zs_cwlog = (unsigned) v;
        }
      if (*s == ',') { s++; continue; }
      if (*s) goto bad;
      return 0;
    }
bad:
  fprintf (stderr, "Incorrect parameter: %s \n", arg);
  return -1;
big:
  fprintf (stderr, "error: numeric value overflows 32-bit unsigned int \n");
  return -1;
}

/* A decoder owns one frame. Only advance the shared input cursor past bytes
   it consumed: the next byte can start a completely different format. */
enum zs_format { ZS_NEW, ZS_ZSTD, ZS_GZIP, ZS_XZ, ZS_LZMA, ZS_LZ4, ZS_RAW };
struct zs_decoder {
  enum zs_format format;
  z_stream gz;
  lzma_stream xz;
  LZ4F_dctx *lz4;
};

static void
zs_decoder_end (struct zs_decoder *d)
{
  if (d->format == ZS_GZIP) inflateEnd (&d->gz);
  if (d->format == ZS_XZ || d->format == ZS_LZMA) lzma_end (&d->xz);
  if (d->lz4) LZ4F_freeDecompressionContext (d->lz4);
  *d = (struct zs_decoder) { .xz = LZMA_STREAM_INIT };
}

/* zstd needs four bytes even for signatures it distinguishes by two.
   A short tail reaches here only at EOF. */
static int
zs_decoder_start (struct zs_decoder *d, const unsigned char *p, size_t n,
                  const char *name, int pass)
{
  if (n >= 4)
    {
      if (zs_frame_magic (p) || (p[0] >= 0x25 && p[0] <= 0x27 && !memcmp (p + 1, "\xb5\x2f\xfd", 3)))
        { d->format = ZS_ZSTD; return 0; }
      if (p[0] == 0x1f && p[1] == 0x8b)
        {
          d->format = ZS_GZIP;
          if (inflateInit2 (&d->gz, 15 + 16) == Z_OK) return 0;
          goto nomem;
        }
      if ((p[0] == 0xfd && p[1] == 0x37) || (p[0] == 0x5d && p[1] == 0))
        {
          /* -M limits the Zstandard window. Allow ordinary XZ dictionaries
             even with a smaller -M, but bound memory on a corrupt header. */
          uint64_t limit = ZS_MEMLIMIT ();
          if (limit < (1u << ZS_WINDOW_LOG_MAX)) limit = 1u << ZS_WINDOW_LOG_MAX;
          limit += 1u << 20;
          d->format = p[0] == 0xfd ? ZS_XZ : ZS_LZMA;
          lzma_ret r = d->format == ZS_XZ ? lzma_stream_decoder (&d->xz, limit, 0)
                                           : lzma_alone_decoder (&d->xz, limit);
          if (r == LZMA_OK) return 0;
          goto nomem;
        }
      if (!memcmp (p, "\x04\x22\x4d\x18", 4))
        {
          d->format = ZS_LZ4;
          if (!LZ4F_isError (LZ4F_createDecompressionContext (&d->lz4, LZ4F_VERSION))) return 0;
          goto nomem;
        }
    }
  if (pass) { d->format = ZS_RAW; return 0; }
  ZS_ERR ("%s: %s \n", name, n < 4 ? "unknown header" : "unsupported format");
  return -1;
nomem:
  ZS_ERR ("%s: out of memory \n", name);
  return -1;
}

/* Return 0 at the frame boundary, 1 for more data or -1 on error.
   A decoder may have filled part of the output before rejecting a checksum.
   Only publish the output of successful calls. */
static int
zs_decode_other (struct zs_decoder *d, zs_inbuf *ib, zs_outbuf *ob, const char *name)
{
  const unsigned char *p = (const unsigned char *) ib->src + ib->pos;
  size_t n = ib->size - ib->pos;
  if (d->format == ZS_GZIP)
    {
      d->gz.next_in = (Bytef *) p;
      d->gz.avail_in = (uInt) n;
      d->gz.next_out = ob->dst;
      d->gz.avail_out = (uInt) ob->size;
      int r = inflate (&d->gz, Z_NO_FLUSH);
      if (r != Z_OK && r != Z_STREAM_END && !(r == Z_BUF_ERROR && !n))
        { ZS_ERR ("%s: inflate error %d \n", name, r); return -1; }
      ib->pos += n - d->gz.avail_in;
      ob->pos = ob->size - d->gz.avail_out;
      return r != Z_STREAM_END;
    }
  if (d->format == ZS_XZ || d->format == ZS_LZMA)
    {
      d->xz.next_in = p;
      d->xz.avail_in = n;
      d->xz.next_out = ob->dst;
      d->xz.avail_out = ob->size;
      lzma_ret r = lzma_code (&d->xz, LZMA_RUN);
      if (r != LZMA_OK && r != LZMA_STREAM_END)
        { ZS_ERR ("%s: lzma_code decoding error %d \n", name, (int) r); return -1; }
      ib->pos += n - d->xz.avail_in;
      ob->pos = ob->size - d->xz.avail_out;
      return r != LZMA_STREAM_END;
    }
  size_t made = ob->size;
  size_t r = LZ4F_decompress (d->lz4, ob->dst, &made, p, &n, NULL);
  if (LZ4F_isError (r))
    { ZS_ERR ("%s: lz4 decompression error : %s \n", name, LZ4F_getErrorName (r)); return -1; }
  ib->pos += n;
  ob->pos = made;
  return r != 0;
}

/* --format chooses the encoder and default suffix. The decoder always
   identifies each frame from the input, even with an explicit format. */
static const struct zs_format_choice {
  const char *name, *suffix;
  enum zs_format format;
} zs_formats[] = {
  { "zstd", ".zst", ZS_ZSTD }, { "gzip", ".gz", ZS_GZIP },
  { "xz", ".xz", ZS_XZ }, { "lzma", ".lzma", ZS_LZMA }, { "lz4", ".lz4", ZS_LZ4 }
};

static int
zs_encode_other (enum zs_format format, int input, int output, int level, int check, long long size,
                 const char *src, const char *target, unsigned char *in, unsigned char *out)
{
  z_stream gz = { 0 };
  lzma_stream xz = LZMA_STREAM_INIT;
  LZ4F_cctx *lz4 = NULL;
  int rc = -1, end = 0, preset = level > 9 ? 9 : level;
  zs_last_in = zs_last_out = 0;
  if (format == ZS_GZIP)
    {
      int r = deflateInit2 (&gz, preset, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY);
      if (r != Z_OK)
        { ZS_ERR ("error 71 : zstd: %s: deflateInit2 error %d \n", src, r); return -71; }
    }
  else if (format == ZS_LZ4)
    {
      LZ4F_preferences_t prefs = { 0 };
      prefs.frameInfo.blockSizeID = LZ4F_max64KB;
      prefs.frameInfo.contentChecksumFlag = check ? LZ4F_contentChecksumEnabled : LZ4F_noContentChecksum;
      prefs.frameInfo.contentSize = size > 0 ? (unsigned long long) size : 0;
      prefs.compressionLevel = level;
      if (LZ4F_isError (LZ4F_createCompressionContext (&lz4, LZ4F_VERSION))) goto fail;
      size_t n = LZ4F_compressBegin (lz4, out, ZS_CHUNK, &prefs);
      if (LZ4F_isError (n)) goto fail;
      if ((rc = zs_write_all (output, out, n, target)) < 0) goto done;
      zs_last_out = n;
    }
  else
    {
      lzma_ret r;
      if (preset < 0) preset = 0;
      if (format == ZS_XZ) r = lzma_easy_encoder (&xz, preset, LZMA_CHECK_CRC64);
      else
        {
          lzma_options_lzma opts;
          if (lzma_lzma_preset (&opts, preset)) goto fail;
          r = lzma_alone_encoder (&xz, &opts);
        }
      if (r != LZMA_OK) goto fail;
    }

  while (!end)
    {
      /* LZ4 uses the previous block as a dictionary. Give it one whole
         64 KiB block per call, independent of the size of pipe writes. */
      size_t n = 0;
      while (n < ZS_CHUNK / 2)
        {
          ssize_t got = read (input, in + n, ZS_CHUNK / 2 - n);
          if (got < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
          if (got < 0) { ZS_ERR ("%s: %s \n", src, strerror (errno)); rc = -1; goto done; }
          if (!got) break;
          n += (size_t) got;
          if (format != ZS_LZ4) break;
        }
      zs_last_in += n;
      size_t left = n;
      do
        {
          size_t made, before = left;
          if (format == ZS_GZIP)
            {
              gz.next_in = in + n - left; gz.avail_in = (uInt) left;
              gz.next_out = out; gz.avail_out = ZS_CHUNK;
              int r = deflate (&gz, n ? Z_NO_FLUSH : Z_FINISH);
              if (r != Z_OK && r != Z_STREAM_END) goto fail;
              end = r == Z_STREAM_END;
              left = gz.avail_in;
              made = ZS_CHUNK - gz.avail_out;
            }
          else if (format == ZS_LZ4)
            {
              made = n ? LZ4F_compressUpdate (lz4, out, ZS_CHUNK, in, left, NULL)
                       : LZ4F_compressEnd (lz4, out, ZS_CHUNK, NULL);
              if (LZ4F_isError (made)) goto fail;
              left = 0;
              end = !n;
            }
          else
            {
              xz.next_in = in + n - left; xz.avail_in = left;
              xz.next_out = out; xz.avail_out = ZS_CHUNK;
              lzma_ret r = lzma_code (&xz, n ? LZMA_RUN : LZMA_FINISH);
              if (r != LZMA_OK && r != LZMA_STREAM_END) goto fail;
              end = r == LZMA_STREAM_END;
              left = xz.avail_in;
              made = ZS_CHUNK - xz.avail_out;
            }
          if (!end && left == before && !made) goto fail;
          if ((rc = zs_write_all (output, out, made, target)) < 0) goto done;
          zs_last_out += made;
        }
      while (!end && (left || !n));
    }
  rc = 0;
  goto done;
fail:
  ZS_ERR ("%s: compression failed \n", src);
  rc = -1;
done:
  if (format == ZS_GZIP) deflateEnd (&gz);
  if (lz4) LZ4F_freeCompressionContext (lz4);
  lzma_end (&xz);
  return rc;
}

static void zs_update (const char *, enum zs_format, unsigned long long);
static double zs_now (void);

/* --trace is append-only. Only a newly created log gets a header.
   Failure to open the log does not interrupt the data stream. */
static FILE *zs_trace;

static void
zs_trace_open (const char *path)
{
  int flags = O_WRONLY | O_APPEND | O_CLOEXEC;
  int fd, created;
  if (zs_trace) fclose (zs_trace);
  zs_trace = NULL;
  fd = open (path, flags | O_CREAT | O_EXCL, 0666);
  created = fd >= 0;
  if (!created && errno == EEXIST) fd = open (path, flags);
  if (fd < 0) return;
  zs_trace = fdopen (fd, "a");
  if (!zs_trace) { close (fd); return; }
  if (created)
    fputs ("Algorithm, Version, Method, Mode, Level, Workers, Dictionary Size, "
           "Uncompressed Size, Compressed Size, Duration Nanos, Compression Ratio, Speed MB/s\n", zs_trace);
}

static void
zs_trace_frame (int decode, int single, int level, unsigned long long plain,
                unsigned long long packed, double start)
{
  double elapsed = (zs_now () - start) * 1e9;
  unsigned long long ns = elapsed >= 1 ? (unsigned long long) elapsed : 1;
  fprintf (zs_trace, "zstd, %d, %s, %s, %d, 0, %zu, %llu, %llu, %llu, %.2f, %.2f\n",
           ZSTD_VERSION_NUMBER, decode ? "decompress" : "compress",
           single ? "single-pass" : "streaming", decode ? 0 : level,
           zs_dict_size, plain, packed, ns, packed ? (double) plain / packed : 0, plain * 1000.0 / ns);
}

static int
zs_stream (int input, int output, int decompress, int level, int pass_through, int no_content_size,
           int check, long long pledged, const char *src, const char *target, enum zs_format format, int sparse)
{
  unsigned char *in = NULL, *out = NULL;
  ZSTD_CStream *cs = NULL; zs_dstream *ds = NULL;
  size_t r = 1, pending = 0;
  struct zs_decoder decoder = { .xz = LZMA_STREAM_INIT };
  struct zs_sparse holes = { .enabled = decompress && sparse > 0 };
  size_t capacity = decompress ? ZSTD_DStreamInSize () : ZS_CHUNK;
  int rc = -1, eof = 0;
  unsigned long long consumed = 0, produced = 0, frame_out = 0;
  unsigned long long frame_in = 0;
  double started = zs_trace ? zs_now () : 0;
  int trace_native = 0, single = 0;
  unsigned char hdr[18]; size_t hdr_len = 0; int hdr_want = decompress;
  zs_passed = 0;
  in = malloc (capacity); out = malloc (ZS_CHUNK);
  if (!in || !out) goto nomem;
  if (!decompress && format != ZS_ZSTD)
    {
      rc = zs_encode_other (format, input, output, level, check, src == zs_stdin_arg ? -1 : pledged,
                            src, target, in, out);
      free (in); free (out);
      return rc;
    }
  if (decompress)
    {
      ds = zs.createDStream ();
      if (!ds) goto nomem;
      r = zs.initDStream (ds);
      if (zs.isError (r)) goto liberr;
      /* The decoder refuses a frame whose window is above the limit; a
         --patch-from reference raises it to cover the reference. */
      size_t limit = ZS_MEMLIMIT ();
      if (zs_prefix && ((size_t) 1 << zs_window_log (zs_dict_size)) > limit)
        limit = (size_t) 1 << zs_window_log (zs_dict_size);
      if (zs.DCtx_setMaxWindowSize)
        r = zs.DCtx_setMaxWindowSize (ds, limit);
      else
        {
          int log = 10;
          while (log < 31 && ((size_t) 2 << log) <= limit) log++;
          r = zs.DCtx_setParameter (ds, ZSTD_d_windowLogMax, log);
        }
      if (!zs.isError (r) && !check)
        r = zs.DCtx_setParameter (ds, ZSTD_d_forceIgnoreChecksum, ZSTD_d_ignoreChecksum);
      if (!zs.isError (r) && zs_dict)
        r = zs_prefix ? zs.DCtx_refPrefix (ds, zs_dict, zs_dict_size)
                      : zs.DCtx_loadDictionary (ds, zs_dict, zs_dict_size);
    }
  else
    {
      cs = zs.createCStream ();
      if (!cs) goto nomem;
      r = zs.initCStream (cs, level);
      if (!zs.isError (r) && no_content_size)
        r = zs.CCtx_setParameter (cs, ZSTD_c_contentSizeFlag, 0);
      /* zstd records a content checksum by default (x3-037), and the size
         of a regular input file in the frame header (x3-038). */
      if (!zs.isError (r))
        r = zs.CCtx_setParameter (cs, ZSTD_c_checksumFlag, check);
      if (!zs.isError (r) && zs_no_dictid)
        r = zs.CCtx_setParameter (cs, ZSTD_c_dictIDFlag, 0);
      if (!zs.isError (r) && pledged >= 0)
        r = zs.CCtx_setPledgedSrcSize (cs, (unsigned long long) pledged);
      if (!zs.isError (r))
        r = zs_set_cparams (cs);
      if (!zs.isError (r) && zs_dict && zs_prefix)
        {
          /* --patch-from: a window that reaches back over the reference,
             or the larger one --long or --zstd=wlog asked for. */
          size_t span = zs_dict_size > (size_t) (pledged > 0 ? pledged : 0) ? zs_dict_size : (size_t) pledged;
          int wlog = zs_window_log (span);
          r = zs.CCtx_setParameter (cs, ZSTD_c_windowLog, wlog > (int) zs_cwlog ? wlog : (int) zs_cwlog);
          if (!zs.isError (r)) r = zs.CCtx_setParameter (cs, ZSTD_c_enableLongDistanceMatching, 1);
          if (!zs.isError (r)) r = zs.CCtx_refPrefix (cs, zs_dict, zs_dict_size);
        }
      else if (!zs.isError (r) && zs_dict)
        r = zs.CCtx_loadDictionary (cs, zs_dict, zs_dict_size);
    }
  if (zs.isError (r)) goto liberr;
  r = 1;                              /* Empty compressed input is incomplete. */
  for (;;)
    {
      ssize_t n;
      zs_inbuf ib;
      /* Use one full decoder input block at a time. A pipe can split a
         magic value, even between two frames in the same read. */
      size_t retained = pending;
      while (!eof && pending < capacity)
        {
          do n = read (input, in + pending, capacity - pending); while (n < 0 && errno == EINTR && !bos_program_is_dead ());
          if (n < 0) { rc = -1; ZS_ERR ("%s: %s \n", src, strerror (errno)); goto done; }
          if (!n) { eof = 1; break; }
          consumed += (size_t) n;
          pending += (size_t) n;
          if (!decompress) break;
        }
      if (!pending || (eof && decoder.format == ZS_ZSTD && pending == retained)) break;
      ib.src = in; ib.size = pending; ib.pos = 0;
      pending = 0;
      for (;;)
        {
          zs_outbuf ob = { out, ZS_CHUNK, 0 };
          size_t before = ib.pos;
          size_t left = ib.size - ib.pos;
          if (decompress && decoder.format == ZS_NEW)
            {
              if (left < 4 && !eof)
                {
                  memmove (in, in + ib.pos, left);
                  pending = left;
                  break;
                }
              if (zs_decoder_start (&decoder, in + ib.pos, left, src, pass_through) < 0)
                { rc = -1; goto done; }
              /* Count only native data frames. The decoder can consume
                 a complete frame with known size in one call. */
              trace_native = zs_trace && decoder.format == ZS_ZSTD && in[ib.pos] == 0x28;
              if (trace_native)
                {
                  started = zs_now ();
                  frame_in = consumed - left;
                  single = zs.getFrameContentSize (in + ib.pos, left) <= ZS_CHUNK;
                }
              frame_out = produced;
              hdr_want = decoder.format == ZS_ZSTD;
              hdr_len = 0;
            }
          if (decoder.format == ZS_RAW)
            {
              if ((rc = zs_store (&holes, output, in + ib.pos, left, target)) < 0) goto done;
              zs_passed = 1;
              break;
            }
          if (hdr_want)
            {
              /* Keep the start of each frame for the window message. */
              size_t take = ib.size - ib.pos < sizeof hdr - hdr_len ? ib.size - ib.pos : sizeof hdr - hdr_len;
              memcpy (hdr + hdr_len, in + ib.pos, take);
              hdr_len += take;
              if (hdr_len == sizeof hdr) hdr_want = 0;
            }
          if (!decompress || decoder.format == ZS_ZSTD)
            {
              r = decompress ? zs.decompressStream (ds, &ob, &ib) : zs.compressStream (cs, &ob, &ib);
              if (zs.isError (r)) goto liberr;
            }
          else
            {
              int more = zs_decode_other (&decoder, &ib, &ob, src);
              if (more < 0) { rc = -1; goto done; }
              r = (size_t) more;
            }
          if (zs_progress && decoder.format == ZS_ZSTD)
            zs_update (src, decoder.format, produced);
          else if (zs_progress && decoder.format == ZS_LZ4 && ob.pos)
            zs_update (src, decoder.format, produced + ob.pos - frame_out);
          if ((rc = zs_store (&holes, output, out, ob.pos, target)) < 0) goto done;
          produced += ob.pos;
          if (trace_native)
            {
              if (r) single = 0;
              else zs_trace_frame (1, single, 0, produced - frame_out,
                                   consumed - (ib.size - ib.pos) - frame_in, started);
            }
          if (decompress && r == 0) zs_decoder_end (&decoder);
          /* The native decoder asks for the size of the next input.
             A partial checksum at EOF must not release a buffered block. */
          if (decoder.format == ZS_ZSTD && ib.size - ib.pos < r && ib.pos)
            {
              pending = ib.size - ib.pos;
              memmove (in, in + ib.pos, pending);
              break;
            }
          if (ib.pos == ib.size && (!decompress || ob.pos < ob.size || r == 0)) break;
          if (ib.pos == before && ob.pos == 0)
            {
              if (ib.pos == ib.size) break; /* Decoder needs more input. */
              rc = -1; builtin_error ("%s: codec made no progress", src); goto done;
            }
        }
    }
  /* zstd stops with its error 11 when the input is not the size the frame
     header promised (--stream-size, or a file that changed) (r99-a6-007). */
  if (!decompress && pledged >= 0 && consumed != (unsigned long long) pledged)
    {
      if (zs_display >= 1) fprintf (stderr, "zstd: error 11 : Src size is incorrect \n");
      rc = -11; goto done;
    }
  if (decompress)
    {
      if ((rc = zs_sparse_end (&holes, output, target)) < 0) goto done;
      if (decoder.format != ZS_RAW && r != 0)
        {
          rc = -1;
          if (!consumed) ZS_ERR ("%s: unexpected end of file \n", src);
          else if (decoder.format == ZS_GZIP) ZS_ERR ("%s: premature gz end \n", src);
          else if (decoder.format == ZS_XZ || decoder.format == ZS_LZMA)
            ZS_ERR ("%s: premature lzma end \n", src);
          else if (decoder.format == ZS_LZ4) ZS_ERR ("%s: unfinished lz4 stream \n", src);
          else if (zs_display >= 1) fprintf (stderr, "%s : Read error (39) : premature end \n", src);
          goto done;
        }
    }
  else
    do
      {
        zs_outbuf ob = { out, ZS_CHUNK, 0 };
        r = zs.endStream (cs, &ob);
        if (zs.isError (r)) goto liberr;
        if ((rc = zs_write_all (output, out, ob.pos, target)) < 0) goto done;
        produced += ob.pos;
        if (r && ob.pos == 0) { rc = -1; builtin_error ("%s: encoder made no progress", src); goto done; }
      }
    while (r);
  if (zs_trace && !decompress) zs_trace_frame (0, 0, level, consumed, produced, started);
  rc = 0;
  goto done;
nomem:
  rc = -1;
  builtin_error ("%s: out of memory", src);
  goto done;
liberr:
  rc = -1;
  /* zstd's wording for input that is not a frame. */
  if (decompress && strcmp (zs.getErrorName (r), "Frame requires too much memory for decoding") == 0)
    {
      /* As zstd: the window, the limit, and the options that allow it. */
      const char *name = src;
      unsigned long long ws = zs_header_window (hdr, hdr_len);
      fprintf (stderr, "%s : Decoding error (36) : %s \n", name, zs.getErrorName (r));
      if (ws)
        {
          unsigned wlog = 0;
          while (wlog < 63 && (1ull << wlog) < ws) wlog++;
          if (ws <= UINT32_MAX)
            fprintf (stderr, "%s : Window size larger than maximum : %llu > %u \n", name, ws, ZS_MEMLIMIT ());
          if (wlog <= 31)
            fprintf (stderr, "%s : Use --long=%u or --memory=%lluMB \n", name, wlog,
                     (ws >> 20) + ((ws & ((1u << 20) - 1)) != 0));
          else
            fprintf (stderr, "%s : Window log larger than ZSTD_WINDOWLOG_MAX=31; not supported \n", name);
        }
    }
  else if (!decompress)
    {
      /* A compression error ends zstd with its error 11 (r99-a6-007). */
      if (zs_display >= 1) fprintf (stderr, "zstd: error 11 : %s \n", zs.getErrorName (r));
      rc = -11;
    }
  else if (zs_display >= 1)
    fprintf (stderr, "%s : Decoding error (36) : %s \n", src, zs.getErrorName (r));
done:
  zs_decoder_end (&decoder);
  zs_last_in = consumed; zs_last_out = zs_passed ? 0 : produced;
  if (ds) zs.freeDStream (ds);
  if (cs) zs.freeCStream (cs);
  free (in); free (out);
  return rc;
}


/* pass_through: 1 or 0 for --[no-]pass-through, -1 for zstd's default
   (on for -dcf to standard output). */
struct zs_opts {
  int level, decompress, to_stdout, force, remove, quiet, no_content_size, check;
  int test, recursive, exclude_compressed, pass_through, sparse;
  const char *outname, *output_dir, *mirror;
  long long stream_size;
  const struct zs_format_choice *format;
};

/* A size as zstd 1.5.7 shows it: in the largest binary unit it reaches,
   to three significant digits ("131 KiB", "47.7 KiB", "1.90 MiB",
   "1.000 KiB"), or in whole bytes from -vv up (r99-a6-016). UNIT starts
   with its space. */
static void
zs_human (unsigned long long n, int *prec, double *v, const char **unit)
{
  static const char *units[] = { " B", " KiB", " MiB", " GiB", " TiB", " PiB", " EiB" };
  int u = 0; double x;
  if (zs_display > 3)
    {
      /* Above 2^53 a double no longer holds every byte count. */
      if (n >= 1ULL << 53) { *v = (double) n / (double) (1ULL << 20); *unit = units[2]; *prec = 2; }
      else { *v = (double) n; *unit = units[0]; *prec = 0; }
      return;
    }
  while (u < 6 && n >= (1ULL << (10 * (u + 1)))) u++;
  x = (double) n / (double) (1ULL << (10 * u));
  *unit = units[u]; *v = x;
  *prec = x >= 100 || (unsigned long long) x == n ? 0 : x >= 10 ? 1 : x > 1 ? 2 : 3;
}

static double
zs_now (void)
{
  struct timespec ts;
  clock_gettime (CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* Report the current native frame offset or the bytes emitted by the
   current LZ4 frame. At -vv the CLI shows each decoder step. */
static void
zs_update (const char *src, enum zs_format format, unsigned long long bytes)
{
  double now = zs_now (), amount;
  const char *unit;
  int prec;
  if (zs_display < 4 && now < zs_next_update) return;
  zs_next_update = now + 1.0 / 6;
  if (zs_display < 4 && strlen (src) > 20) src += strlen (src) - 20;
  zs_human (bytes, &prec, &amount, &unit);
  if (format == ZS_LZ4) fprintf (stderr, "\rDecompressed : %.*f%s  ", prec, amount, unit);
  else if (zs_nfiles == 1) fprintf (stderr, "\r%-20s : %.*f%s...     ", src, prec, amount, unit);
  else fprintf (stderr, "\rDecompress: %2d/%2d files. Current: %s : %.*f%s...    ",
                zs_current, zs_nfiles, src, prec, amount, unit);
}

static void
zs_clear_progress (void)
{
  if (zs_progress) fprintf (stderr, "\r%79s\r", "");
}

/* The line zstd 1.5.7 prints on stderr for each input it finishes, from
   display level 2 when the run has one input and from -v with several:
   "f                    : 43.36%   (  47.7 KiB =>   20.7 KiB, f.zst) " or
   "f.zst               : 48894 bytes ". The totals are kept for
   zs_summary_total (r99-a6-015). */
static void
zs_summary_one (const char *src, int decompress, const char *dst)
{
  int pi, po; double vi, vo; const char *ui, *uo;
  zs_tot_in += zs_last_in; zs_tot_out += zs_last_out; zs_tot_files++;
  if (zs_passed || (zs_display < 2 && !zs_progress)) return;
  zs_clear_progress ();
  if (zs_nfiles > 1 && zs_display < 3) return;
  if (decompress) { fprintf (stderr, "%-20s: %llu bytes \n", src, zs_last_out); return; }
  zs_human (zs_last_in, &pi, &vi, &ui);
  zs_human (zs_last_out, &po, &vo, &uo);
  if (!zs_last_in)
    fprintf (stderr, "%-20s :  (%6.*f%s => %6.*f%s, %s) \n", src, pi, vi, ui, po, vo, uo, dst);
  else
    fprintf (stderr, "%-20s :%6.2f%%   (%6.*f%s => %6.*f%s, %s) \n", src,
             (double) zs_last_out / (double) zs_last_in * 100, pi, vi, ui, po, vo, uo, dst);
}

/* With several inputs, one line for them all at the end, from level 2. */
static void
zs_summary_total (int decompress)
{
  int pi, po; double vi, vo; const char *ui, *uo;
  if (zs_nfiles <= 1 || zs_tot_files < 1 || (zs_display < 2 && !zs_progress)) return;
  zs_clear_progress ();
  if (decompress)
    {
      fprintf (stderr, "%d files decompressed : %6llu bytes total \n", zs_tot_files, zs_tot_out);
      return;
    }
  zs_human (zs_tot_in, &pi, &vi, &ui);
  zs_human (zs_tot_out, &po, &vo, &uo);
  fprintf (stderr, "%3d files compressed : %.2f%% (%6.*f%4s => %6.*f%4s)\n", zs_tot_files,
           (double) zs_tot_out / (double) (zs_tot_in + !zs_tot_in) * 100, pi, vi, ui, po, vo, uo);
}

/* zstd 1.5.7 reads a regular file or a FIFO (a process substitution is
   one) and skips anything else, a device such as /dev/null included, with
   its message at display level 1 (r99-a6-017). Returns 1 when SRC is
   skipped; a name that cannot be found is left to open's message. */
static int
zs_not_regular (const char *src)
{
  struct stat st;
  if (stat (src, &st) < 0 || S_ISREG (st.st_mode) || S_ISFIFO (st.st_mode)) return 0;
  if (zs_display >= 1)
    fprintf (stderr, "zstd: %s is %s -- ignored \n", src,
             S_ISDIR (st.st_mode) ? "a directory" : "not a regular file");
  return 1;
}

/* Ask on standard error and read the answer, one line of standard input,
   as zstd does even when it is not a terminal. */
static int
zs_confirm (const char *abort_message)
{
  char c = 0, rest; ssize_t n;
  fflush (stderr);
  while ((n = read (0, &c, 1)) < 0 && errno == EINTR && !bos_program_is_dead ()) QUIT;
  int yes = n == 1 && (c == 'y' || c == 'Y');
  if (!yes) fprintf (stderr, "%s \n", abort_message);
  for (rest = c; n > 0 && rest != '\n';)
    while ((n = read (0, &rest, 1)) < 0 && errno == EINTR && !bos_program_is_dead ()) QUIT;
  return yes;
}

/* An output file. What is written goes to a temporary file beside it, which
   takes its place only when all is well; a FIFO or a device is written
   directly. */
struct zs_out { int fd, direct, replace, regular; char name[PATH_MAX + 8], temp[PATH_MAX + 32]; };

/* Follow a symbolic link to a file that is not there yet: zstd writes
   through it. A link to an existing file is replaced, as zstd does. */
static void
zs_follow_dangling (char *name, size_t size)
{
  struct stat st; char link[PATH_MAX], next[PATH_MAX + 8];
  for (int i = 0; i < 40 && lstat (name, &st) == 0 && S_ISLNK (st.st_mode); i++)
    {
      ssize_t n = readlink (name, link, sizeof link - 1);
      const char *slash = strrchr (name, '/');
      if (n <= 0) return;
      link[n] = 0;
      int dir = *link == '/' || !slash ? 0 : (int) (slash - name) + 1;
      if (snprintf (next, sizeof next, "%.*s%s", dir, name, link) >= (int) sizeof next || strlen (next) >= size) return;
      strcpy (name, next);
    }
}

/* Open OUT->name, after the question zstd asks when it exists and there is
   no -f. Returns 0 or -1. */
static int
zs_out_open (struct zs_out *out, const struct zs_opts *o)
{
  struct stat st;
  out->fd = -1; out->direct = 0; out->replace = o->force; out->temp[0] = 0;
  if (stat (out->name, &st) == 0)
    {
      if (S_ISDIR (st.st_mode)) { ZS_ERR ("%s: %s\n", out->name, strerror (EISDIR)); return -1; }
      if (!S_ISREG (st.st_mode))
        {
          out->direct = 1;
          while ((out->fd = open (out->name, O_WRONLY)) < 0 && errno == EINTR && !bos_program_is_dead ()) QUIT;
          if (out->fd < 0) { ZS_ERR ("%s: %s\n", out->name, strerror (errno)); return -1; }
          return 0;
        }
      /* zstd decides the automatic sparse setting from the destination
         before opening it. A newly created temporary is always regular. */
      out->regular = 1;
      if (!o->force)
        {
          if (zs_display <= 1) { ZS_ERR ("%s already exists; not overwritten  \n", out->name); return -1; }
          fprintf (stderr, "zstd: %s already exists; ", out->name);
          if (zs_stdin_input) { fprintf (stderr, "stdin is an input - not proceeding.\n"); return -1; }
          fprintf (stderr, "overwrite (y/n) ? ");
          if (!zs_confirm ("Not overwritten  \n")) return -1;
          out->replace = 1;
        }
    }
  else if (errno == ENOENT) zs_follow_dangling (out->name, sizeof out->name);
  snprintf (out->temp, sizeof out->temp, "%s.tmp.XXXXXX", out->name);
  out->fd = bos_temp_open (out->temp);
  if (out->fd < 0) { out->temp[0] = 0; ZS_ERR ("%s: %s\n", out->name, strerror (errno)); return -1; }
  return 0;
}

/* Give the finished file the mode and times of SRC, or the mode of a new
   file without one, and its name. Returns 0 or -1. */
static int
zs_out_commit (struct zs_out *out, const struct stat *src)
{
  int fd = out->fd;
  if (!out->direct)
    {
      struct timespec ts[2]; mode_t mask = umask (0); umask (mask);
      if (fchmod (fd, src ? src->st_mode & 07777 : 0666 & ~mask) < 0)
        { builtin_error ("%s: mode: %s", out->name, strerror (errno)); return -1; }
      if (src)
        {
          ts[0] = src->st_atim; ts[1] = src->st_mtim;
          if (futimens (fd, ts) < 0) { builtin_error ("%s: times: %s", out->name, strerror (errno)); return -1; }
        }
    }
  out->fd = -1;
  if (close (fd) < 0) { ZS_ERR ("%s: %s \n", out->name, strerror (errno)); return -1; }
  if (out->direct) return 0;
  /* link provides an atomic no-clobber commit even if a target appeared
     during the stream. rename replaces an old target only with consent. */
  if ((out->replace ? rename (out->temp, out->name) : link (out->temp, out->name)) < 0)
    {
      if (errno == EEXIST) ZS_ERR ("%s already exists; not overwritten  \n", out->name);
      else ZS_ERR ("%s: %s\n", out->name, strerror (errno));
      return -1;
    }
  if (!out->replace && unlink (out->temp) < 0)
    { builtin_error ("%s: temporary file cleanup: %s", out->name, strerror (errno)); return -1; }
  bos_temp_done (out->temp);
  out->temp[0] = 0;
  return 0;
}

/* Let go of an output that was not committed. */
static void
zs_out_drop (struct zs_out *out)
{
  if (out->fd >= 0) close (out->fd);
  if (out->temp[0])
    {
      unlink (out->temp);
      bos_temp_done (out->temp);
    }
}

/* Open one input, with zstd's messages. Returns its descriptor or -1. */
static int
zs_open_input (const char *src, struct stat *st)
{
  int fd = 0;
  if (src != zs_stdin_arg)
    {
      if (zs_not_regular (src)) return -1;
      while ((fd = open (src, O_RDONLY)) < 0 && errno == EINTR && !bos_program_is_dead ()) QUIT;
    }
  else if (zs_display >= 4) fprintf (stderr, "Using stdin for input \n");
  if (fd >= 0 && fstat (fd, st) == 0) return fd;
  if (errno == ENOENT) ZS_ERR ("can't stat %s : %s -- ignored \n", src, strerror (errno));
  else ZS_ERR ("%s: %s \n", src, strerror (errno));
  if (fd > 0) close (fd);
  return -1;
}

static int
zs_same_file (const struct stat *in, const char *out)
{
  struct stat st;
  if (stat (out, &st) < 0 || st.st_dev != in->st_dev || st.st_ino != in->st_ino || !S_ISREG (st.st_mode)) return 0;
  ZS_ERR ("Refusing to open an output file which will overwrite the input file \n");
  return 1;
}

/* Reproduce the source directory below root, dropping leading slashes
   and dot components. Reject a parent step before creating anything. */
static int
zs_mirror_dir (char *dest, size_t room, const char *root, const char *src, int decompress)
{
  const char *p, *slash;
  struct stat st;
  for (p = src; (slash = strchr (p, '/')); p = slash + 1)
    if (slash - p == 2 && p[0] == '.' && p[1] == '.')
      {
        if (zs_display >= 2)
          fprintf (stderr, "zstd: --output-dir-mirror cannot %s '%s' into '%s'%s\n",
                   decompress ? "decompress" : "compress", src, root, decompress ? "" : " ");
        return -1;
      }

  size_t used = strlen (root);
  if (used >= room) goto too_long;
  memcpy (dest, root, used + 1);
  if (mkdir (dest, 0777) < 0 && errno != EEXIST)
    ZS_ERR ("failed to create DIR %s: %s\n", dest, strerror (errno));
  for (p = src; (slash = strchr (p, '/')); p = slash + 1)
    {
      size_t len = (size_t) (slash - p);
      char original[PATH_MAX];
      mode_t mode = 0777;
      if (!len || (len == 1 && *p == '.')) continue;
      if ((size_t) (slash - src) >= sizeof original || used + len + 2 > room) goto too_long;
      memcpy (original, src, slash - src);
      original[slash - src] = 0;
      if (!stat (original, &st)) mode = st.st_mode & 0777;
      else ZS_ERR ("failed to get DIR stats %s: %s\n", original, strerror (errno));
      if (used && dest[used - 1] != '/') dest[used++] = '/';
      memcpy (dest + used, p, len);
      used += len;
      dest[used] = 0;
      if (mkdir (dest, mode) < 0)
        {
          if (errno != EEXIST) ZS_ERR ("failed to create DIR %s: %s\n", dest, strerror (errno));
          else if (lstat (dest, &st) || S_ISLNK (st.st_mode))
            { ZS_ERR ("%s: %s\n", dest, strerror (ELOOP)); return -1; }
        }
    }
  return 0;
too_long:
  ZS_ERR ("%s: %s\n", src, strerror (ENAMETOOLONG));
  return -1;
}

/* A shared destination gets one set of messages, even when some
   sources fail to open. Individual targets are reported as opened. */
static void
zs_describe_output (const struct zs_opts *o, int to_stdout, int regular)
{
  if (zs_display < 4 || o->test) return;
  if (to_stdout) fprintf (stderr, "Using stdout for output \n");
  if (!o->decompress || o->sparse || regular) return;
  if (to_stdout) fprintf (stderr, "Sparse File Support is automatically disabled on stdout ; try --sparse \n");
  else fprintf (stderr, "Sparse File Support is disabled when output is not a file \n");
}

/* Compress or decompress one input to its target. Returns 0 or -1, or less
   than -1 for an error which ends the run with that status. */
static int
zs_one (const char *src, struct zs_opts *o)
{
  int in_fd = -1, from_stdin = src == zs_stdin_arg;
  int to_stdout = o->test || o->to_stdout || (from_stdin && !o->outname)
                  || (o->outname && strcmp (o->outname, "-") == 0);
  int sink = -1;
  struct zs_out out = { .fd = -1 };
  char *target = out.name; size_t room = sizeof out.name;
  struct stat st, dst, source_path; int rc = -1, n;

  if (!o->decompress && !o->test && o->exclude_compressed)
    {
      const char *ext = strrchr (src, '.');
      static const char *const suffixes[] = { ".zst", ".tzst", ".gz", ".tgz", ".xz", ".txz",
        ".bz2", ".tbz2", ".lz4", ".tlz4", ".lzma", ".zip", ".7z", ".rar", NULL };
      for (int i = 0; ext && suffixes[i]; i++) if (!strcmp (ext, suffixes[i])) return 0;
    }
  if (!to_stdout)
    {
      const char *dir = "", *base = src;
      char mirrored[PATH_MAX];
      if ((o->output_dir || o->mirror) && !o->outname)
        {
          const char *slash = strrchr (src, '/');
          if (o->mirror)
            {
              if (zs_mirror_dir (mirrored, sizeof mirrored, o->mirror, src, o->decompress)) return -1;
              dir = mirrored;
            }
          else dir = o->output_dir;
          if (slash) base = slash + 1;
        }
      const char *sep = *dir && dir[strlen (dir) - 1] != '/' ? "/" : "";
      if (o->outname) n = snprintf (target, room, "%s", o->outname);
      else if (o->decompress)
        {
          size_t l = strlen (base);
          /* zstd goes by the name alone, whatever the file holds. */
          static const struct { const char *suffix, *end; } names[] = {
            { ".zst", "" }, { ".zstd", "" }, { ".tzst", ".tar" }, { ".gz", "" },
            { ".tgz", ".tar" }, { ".lzma", "" },
            { ".xz", "" }, { ".txz", ".tar" }, { ".lz4", "" }, { ".tlz4", ".tar" } };
          size_t keep = 0, k = 0;
          for (; k < sizeof names / sizeof *names; k++)
            {
              size_t len = strlen (names[k].suffix);
              if ((l > len || (l == len && base != src)) && !memcmp (base + l - len, names[k].suffix, len))
                { keep = l - len; break; }
            }
          if (k == sizeof names / sizeof *names)
            {
              ZS_ERR ("%s: unknown suffix (.zst/.tzst/.gz/.tgz/.lzma/.xz/.txz/.lz4/.tlz4 expected). "
                      "Can't derive the output file name. Specify it with -o dstFileName. Ignoring.\n", src);
              return -1;
            }
          if (keep + 4 >= room) { builtin_error ("%s: target name too long", src); return -1; }
          n = snprintf (target, room, "%s%s%.*s%s", dir, sep, (int) keep, base, names[k].end);
        }
      else n = snprintf (target, room, "%s%s%s%s", dir, sep, base, o->format->suffix);
      if (n < 0 || (size_t) n >= room)
        { builtin_error ("%s: target name too long", src); return -1; }
    }

  if ((in_fd = zs_open_input (src, &st)) < 0) return -1;
  if (!from_stdin && lstat (src, &source_path) < 0)
    { ZS_ERR ("%s: %s \n", src, strerror (errno)); goto out; }
  if (!to_stdout && (zs_same_file (&st, target) || zs_out_open (&out, o) < 0)) goto out;
  if (!o->to_stdout || zs_nfiles == 1) zs_describe_output (o, to_stdout, out.regular);
  /* Once automatic sparse writes are turned off for a non-file or
     a new path, they stay off for the remaining inputs in this run. */
  if (!o->sparse && !out.regular) o->sparse = -1;
  /* -t decodes and discards (x3-034). */
  if (o->test && (sink = open ("/dev/null", O_WRONLY)) < 0)
    { builtin_error ("/dev/null: %s", strerror (errno)); goto out; }
  /* -11: zstd's error 11, which ends the run (r99-a6-007). */
  if ((n = zs_stream (in_fd, o->test ? sink : to_stdout ? 1 : out.fd, o->decompress || o->test, o->level,
                      o->pass_through >= 0 ? o->pass_through
                        : !o->test && o->force && (o->to_stdout || (from_stdin && !o->outname)),
                      o->no_content_size, o->check,
                      !from_stdin && S_ISREG (st.st_mode) ? (long long) st.st_size : o->stream_size,
                      src, to_stdout ? ZS_STDOUT : target, o->format->format,
                      !o->test && o->sparse >= 0)) < 0) { rc = n; goto out; }
  /* Close input before publication/removal so delayed input errors also keep
     the old destination and source. Never close the shell's stdin. */
  if (!from_stdin)
    {
      int fd = in_fd; in_fd = -1;
      if (close (fd) < 0) { ZS_ERR ("%s: %s \n", src, strerror (errno)); goto out; }
    }
  if (!to_stdout && zs_out_commit (&out, from_stdin ? NULL : &st) < 0) goto out;
  /* --rm: zstd removes the source once its output, /dev/null included,
     is complete. */
  if (!to_stdout && o->remove && !from_stdin)
    {
      if (lstat (src, &dst) < 0 || dst.st_dev != source_path.st_dev || dst.st_ino != source_path.st_ino)
        { builtin_error ("%s: source changed; not removed", src); goto out; }
      if (unlink (src) < 0) { ZS_ERR ("%s: %s \n", src, strerror (errno)); goto out; }
    }
  zs_summary_one (src, o->decompress || o->test, to_stdout ? ZS_STDOUT : target);
  rc = 0;
out:
  if (sink >= 0) close (sink);
  if (!from_stdin && in_fd >= 0) close (in_fd);
  zs_out_drop (&out);
  return rc;
}

/* Several inputs and -o: their frames one after another in OUT, after the
   question zstd asks without -f. Returns the run's status. */
static int
zs_concat (const struct zs_opts *o)
{
  struct zs_out out = { .fd = -1 }; struct stat st;
  int status = EXECUTION_SUCCESS, done = 0;
  if (zs_display <= 1 && !o->force)
    {
      if (zs_display == 1)
        fprintf (stderr, "Concatenating multiple processed inputs into a single output loses file metadata. \nAborting. \n");
      return EXECUTION_FAILURE;
    }
  if (zs_display >= 2)
    {
      fprintf (stderr, "zstd: WARNING: all input files will be processed and concatenated into a single output file: %s \n"
               "The concatenated output CANNOT regenerate original file names nor directory structure. \n", o->outname);
      if (o->remove) fprintf (stderr, "Since it's a destructive operation, input files will not be removed. \n");
    }
  if (!o->force)
    {
      if (zs_stdin_input) { fprintf (stderr, "stdin is an input - not proceeding.\n"); return EXECUTION_FAILURE; }
      fprintf (stderr, "Proceed? (y/n): ");
      if (!zs_confirm ("Aborting...")) return EXECUTION_FAILURE;
    }
  if (snprintf (out.name, sizeof out.name, "%s", o->outname) >= (int) sizeof out.name)
    { builtin_error ("%s: target name too long", o->outname); return EXECUTION_FAILURE; }
  /* zstd truncates OUT even when it is one of the inputs, which loses it. */
  for (int i = 0; i < zs_nnames; i++)
    if ((zs_names[i] != zs_stdin_arg ? stat (zs_names[i], &st) : fstat (0, &st)) == 0 && zs_same_file (&st, out.name))
      return EXECUTION_FAILURE;
  if (zs_out_open (&out, o) < 0) return EXECUTION_FAILURE;
  zs_describe_output (o, 0, out.regular);
  for (int i = 0; i < zs_nnames; i++)
    {
      const char *src = zs_names[i]; int stdin_src = src == zs_stdin_arg, in, r;
      zs_current = i + 1;
      if ((in = zs_open_input (src, &st)) < 0) { status = EXECUTION_FAILURE; continue; }
      done++;
      r = zs_stream (in, out.fd, o->decompress, o->level, o->decompress && o->pass_through > 0, o->no_content_size, o->check,
                     o->decompress ? -1 : !stdin_src && S_ISREG (st.st_mode) ? (long long) st.st_size : o->stream_size,
                     src, out.name, o->format->format, o->sparse ? o->sparse : out.regular);
      if (!stdin_src) close (in);
      /* As zstd, what came before an error that ends the run stays. */
      if (r < -1) { status = -r; break; }
      if (r < 0) status = EXECUTION_FAILURE;
      else zs_summary_one (src, o->decompress, out.name);
    }
  /* With no input to read, an old OUT stays. */
  if (!done || zs_out_commit (&out, NULL) < 0) { zs_out_drop (&out); return status > 1 ? status : EXECUTION_FAILURE; }
  if (status <= 1) zs_summary_total (o->decompress);
  return status;
}

/* ---- -l: frame summary, in zstd's table (x3-034) ---- */
struct zs_info { unsigned frames, skips; unsigned long long csize, dsize, window; int dknown, check;
                 unsigned dict_id, sum; };

static void
zs_list_row (const struct zs_info *i, const char *name, int files)
{
  int pc, pd; double vc, vd; const char *uc, *ud;
  zs_human (i->csize, &pc, &vc, &uc);
  printf ("%6u  %5u  %6.*f%4s  ", i->frames, i->skips, pc, vc, uc);
  if (i->dknown)
    {
      zs_human (i->dsize, &pd, &vd, &ud);
      printf ("%8.*f%4s  %5.3f  ", pd, vd, ud, i->csize ? (double) i->dsize / (double) i->csize : 0.0);
    }
  else
    printf ("                     ");
  printf ("%5s  ", i->check ? "XXH64" : "None");
  if (!name) printf ("%d files\n", files); else printf ("%s\n", name);
}

/* Read FILE whole and walk its frames. Returns 0, or -1 after a message. */
static int
zs_list_one (const char *name, struct zs_info *i)
{
  unsigned char *b = NULL; size_t len = 0, cap = 0, off = 0; int fd, rc = -1;
  memset (i, 0, sizeof *i); i->dknown = 1; i->check = 1;
  struct stat st;
  if (stat (name, &st) < 0 || !S_ISREG (st.st_mode))
    { if (zs_display >= 1) fprintf (stderr, "Error : %s is not a file \n", name); return -1; }
  fd = open (name, O_RDONLY);
  if (fd < 0)
    {
      ZS_ERR ("%s: %s \n", name, strerror (errno));
      if (zs_display >= 1) fprintf (stderr, "Error: could not open source file %s \n", name);
      return -1;
    }
  for (;;)
    {
      ssize_t n;
      if (len == cap)
        {
          unsigned char *nb = realloc (b, cap = cap ? cap * 2 : ZS_CHUNK);
          if (!nb) { builtin_error ("%s: out of memory", name); goto done; }
          b = nb;
        }
      n = read (fd, b + len, cap - len);
      if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
      if (n < 0) { builtin_error ("%s: read: %s", name, strerror (errno)); goto done; }
      if (n == 0) break;
      len += (size_t) n;
    }
  if (len < 4 || !zs_frame_magic (b))
    {
      if (len < 6 && zs_display >= 1) fprintf (stderr, "Error: reached end of file with incomplete frame \n");
      printf ("File \"%s\" not compressed by zstd \n", name);
      goto done;
    }
  while (off < len)
    {
      if (len - off >= 8 && (b[off] & 0xf0) == 0x50 && b[off + 1] == 0x2a && b[off + 2] == 0x4d && b[off + 3] == 0x18)
        {
          unsigned long long sz = 8 + ((unsigned long long) b[off + 4] | (unsigned long long) b[off + 5] << 8
                                       | (unsigned long long) b[off + 6] << 16 | (unsigned long long) b[off + 7] << 24);
          if (sz > len - off) goto bad;
          i->skips++; off += sz; continue;
        }
      if (len - off < 5 || !zs_frame_magic (b + off)) goto bad;
      {
        size_t fs = zs.findFrameCompressedSize (b + off, len - off);
        unsigned long long ds = zs.getFrameContentSize (b + off, len - off);
        if (zs.isError (fs)) goto bad;
        if (!(b[off + 4] & 4)) i->check = 0;
        if (i->frames == 0)
          {
            /* -lv: the first frame's header fields and checksum. */
            unsigned fhd = b[off + 4], pos = off + 5, single = fhd >> 5 & 1;
            static const unsigned dsz[] = { 0, 1, 2, 4 };
            if (!single && pos < len)
              {
                unsigned wd = b[pos++]; unsigned long long base = 1ULL << (10 + (wd >> 3));
                i->window = base + (base / 8) * (wd & 7);
              }
            for (unsigned k = 0; k < dsz[fhd & 3] && pos + k < len; k++) i->dict_id |= (unsigned) b[pos + k] << (8 * k);
            if (single) i->window = ds == ZSTD_CONTENTSIZE_UNKNOWN || ds == ZSTD_CONTENTSIZE_ERROR ? 0 : ds;
            if ((fhd & 4) && fs >= 4)
              i->sum = (unsigned) b[off + fs - 4] | (unsigned) b[off + fs - 3] << 8
                       | (unsigned) b[off + fs - 2] << 16 | (unsigned) b[off + fs - 1] << 24;
          }
        if (ds == ZSTD_CONTENTSIZE_UNKNOWN || ds == ZSTD_CONTENTSIZE_ERROR) i->dknown = 0;
        else i->dsize += ds;
        i->frames++; off += fs;
      }
    }
  i->csize = len;
  rc = 0;
  goto done;
bad:
  fprintf (stderr, "Error: could not decode frame in file \"%s\" \n", name);
done:
  close (fd); free (b);
  return rc;
}

/* -lv's sizes: "1.85 KiB (1892 B)", "131 KiB (134021 B)". */
static void
zs_size_line (const char *label, unsigned long long n)
{
  int p; double v; const char *u;
  zs_human (n, &p, &v, &u);
  printf ("%s: %.*f%s (%llu B)\n", label, p, v, u, n);
}

/* zstd's banner on stderr, from -v (display level 3) up. */
static void
zs_welcome (void)
{
  fprintf (stderr, "*** Zstandard CLI (%d-bit) v%s, by Yann Collet ***\n", (int) (sizeof (void *) * 8), ZSTD_VERSION_STRING);
}

static int
zs_list (int verbose)
{
  struct zs_info t, i; int n = 0, status = EXECUTION_SUCCESS;
  memset (&t, 0, sizeof t); t.dknown = 1; t.check = 1;
  if (zs_stdin_input) ZS_ERR ("--list does not support reading from standard input \n");
  if (!zs_nnames || zs_stdin_input)
    {
      if (!zs_nnames && zs_display >= 1) fprintf (stderr, "No files given \n");
      return EXECUTION_FAILURE;
    }
  if (verbose)
    {
      zs_welcome ();
      for (int f = 0; f < zs_nnames; f++)
        {
          if (zs_list_one (zs_names[f], &i) < 0) { status = EXECUTION_FAILURE; continue; }
          printf ("%s \n# Zstandard Frames: %u\n", zs_names[f], i.frames);
          if (i.skips) printf ("# Skippable Frames: %u\n", i.skips);
          printf ("DictID: %u\n", i.dict_id);
          zs_size_line ("Window Size", i.window);
          zs_size_line ("Compressed Size", i.csize);
          if (i.dknown)
            {
              zs_size_line ("Decompressed Size", i.dsize);
              printf ("Ratio: %.4f\n", i.csize ? (double) i.dsize / (double) i.csize : 0.0);
            }
          if (i.check) printf ("Check: XXH64 %08x\n\n", i.sum); else printf ("Check: None\n\n");
        }
      return status;
    }
  printf ("Frames  Skips  Compressed  Uncompressed  Ratio  Check  Filename\n");
  for (int f = 0; f < zs_nnames; f++)
    {
      if (zs_list_one (zs_names[f], &i) < 0) { status = EXECUTION_FAILURE; continue; }
      zs_list_row (&i, zs_names[f], 0);
      t.frames += i.frames; t.skips += i.skips; t.csize += i.csize; t.dsize += i.dsize;
      t.dknown &= i.dknown; t.check &= i.check; n++;
    }
  if (zs_nnames > 1)
    {
      printf ("----------------------------------------------------------------- \n");
      zs_list_row (&t, NULL, n);
    }
  return status;
}

static int
zs_add_name (const char *name)
{
  if (zs_nnames == zs_names_size)
    {
      int size = zs_names_size ? zs_names_size * 2 : 64;
      char **names = realloc (zs_names, (size_t) size * sizeof *names);
      if (!names) { builtin_error ("%s", strerror (ENOMEM)); return -1; }
      zs_names = names; zs_names_size = size;
    }
  if (name == zs_stdin_arg) zs_names[zs_nnames] = zs_stdin_arg;
  else if (!(zs_names[zs_nnames] = strdup (name))) { builtin_error ("%s", strerror (ENOMEM)); return -1; }
  zs_nnames++;
  return 0;
}

static void
zs_free_names (void)
{
  while (zs_nnames > 0)
    if (zs_names[--zs_nnames] != zs_stdin_arg) free (zs_names[zs_nnames]);
}

/* -r: add the regular files below DIR. Symbolic links are skipped with
   zstd's warning unless -f follows them. */
static int
zs_walk (const char *dir, const struct zs_opts *o)
{
  DIR *d = opendir (dir); struct dirent *e; int rc = 0;
  if (!d)
    {
      if (zs_display >= 1) fprintf (stderr, "Cannot open directory '%s': %s\n", dir, strerror (errno));
      return -1;
    }
  while (rc == 0 && (e = readdir (d)) != NULL)
    {
      char path[PATH_MAX]; struct stat st;
      if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, "..")) continue;
      if (snprintf (path, sizeof path, "%s/%s", dir, e->d_name) >= (int) sizeof path)
        { builtin_error ("%s/%s: name too long", dir, e->d_name); rc = -1; break; }
      if (lstat (path, &st) < 0) continue;
      if (S_ISLNK (st.st_mode))
        {
          if (!o->force)
            {
              if (zs_display >= 2) fprintf (stderr, "Warning : %s is a symbolic link, ignoring\n", path);
              continue;
            }
          /* Never walk through a link: it may lead back up. */
          if (stat (path, &st) < 0 || S_ISDIR (st.st_mode)) continue;
        }
      if (S_ISDIR (st.st_mode)) rc = zs_walk (path, o);
      else if (S_ISREG (st.st_mode)) rc = zs_add_name (path);
    }
  closedir (d);
  return rc;
}

/* File lists follow the command line operands. Each entry is a literal
   filename, including leading dashes, spaces and carriage returns. */
static int
zs_read_list (const char *file, const struct zs_opts *o)
{
  FILE *fp = fopen (file, "r");
  size_t cap = 0;
  char *line = NULL;
  int any = 0, failed = 0;
  ssize_t n;
  if (!fp) goto bad;
  while ((n = getline (&line, &cap, fp)) > 0)
    {
      struct stat st;
      char *nul = memchr (line, 0, (size_t) n);
      if (nul == line) break;
      if (line[n - 1] == '\n') line[n - 1] = 0;
      any = 1;
      if (o->recursive && !stat (line, &st) && S_ISDIR (st.st_mode))
        failed = zs_walk (line, o) < 0;
      else failed = zs_add_name (line) < 0;
      if (failed || nul) break;
    }
  free (line);
  int error = ferror (fp) || (n < 0 && !feof (fp));
  if (fclose (fp) == 0 && !error && any) return failed ? -1 : 0;
bad:
  ZS_ERR ("error reading %s \n", file);
  return -1;
}

/* Parse a count for an option or ZSTD_NBTHREADS. Short options can
   continue after the number. An omitted count is zero. */
static int
zs_count (const char *p, unsigned *out, const char **end)
{
  unsigned long long v = 0;
  int shift = 0;
  for (; *p >= '0' && *p <= '9'; p++)
    if ((v = v * 10 + (unsigned) (*p - '0')) > UINT_MAX) return 2;
  if (*p == 'K' || *p == 'M')
    {
      shift = *p++ == 'K' ? 10 : 20;
      if ((v << shift) > UINT_MAX) return 2;
      if (*p == 'i') p++;
      if (*p == 'B') p++;
    }
  if (end) *end = p;
  else if (*p) return 1;
  *out = (unsigned) (v << shift);
  return 0;
}

static int
zs_u32 (const char *p, unsigned *out)
{
  int error = zs_count (p, out, NULL);
  if (error) zs_pause = 0;  /* A fatal numeric error bypasses -p. */
  if (error == 1)
    fprintf (stderr, "error: only numeric values with optional suffixes K, KB, KiB, M, MB, MiB are allowed \n");
  if (error == 2)
    fprintf (stderr, "error: numeric value overflows 32-bit unsigned int \n");
  return error != 0;
}

static unsigned
zs_cpus (int logical)
{
  long n = sysconf (_SC_NPROCESSORS_ONLN);
  unsigned cpus = n > 0 ? (unsigned) n : 1;
  if (logical) return cpus;
  /* /proc also works inside a container without a mounted sysfs. */
  FILE *fp = fopen ("/proc/cpuinfo", "r");
  if (fp)
    {
      unsigned siblings = 0, cores = 0;
      char line[1024];
      while ((!siblings || !cores) && fgets (line, sizeof line, fp))
        {
          if (sscanf (line, "siblings : %u", &siblings) != 1)
            sscanf (line, "cpu cores : %u", &cores);
        }
      fclose (fp);
      if (cores && siblings >= cores && cpus >= siblings / cores)
        cpus /= siblings / cores;
    }
  return cpus;
}

static unsigned
zs_default_workers (int display)
{
  const char *env = getenv ("ZSTD_NBTHREADS");
  if (env)
    {
      unsigned count;
      int error = *env >= '0' && *env <= '9' ? zs_count (env, &count, NULL) : 1;
      if (!error) return count;
      if (display >= 2)
        fprintf (stderr, "Ignore environment variable setting ZSTD_NBTHREADS=%s: %s \n", env,
                 error == 2 ? "numeric value too large" : "not a valid unsigned value");
    }
  unsigned n = zs_cpus (1) / 4;
  return n < 1 ? 1 : n > 4 ? 4 : n;
}

/* --show-default-cparams (r83-a3-007): the parameters libzstd picks for
   LEVEL, NAME's size and the dictionary's, on stderr as zstd prints them. */
static void
zs_show_cparams (const char *name, int level, size_t dict_size)
{
  static const char *const strategies[] = { "", "ZSTD_fast", "ZSTD_dfast", "ZSTD_greedy",
    "ZSTD_lazy", "ZSTD_lazy2", "ZSTD_btlazy2", "ZSTD_btopt", "ZSTD_btultra", "ZSTD_btultra2" };
  unsigned long long size = ZSTD_CONTENTSIZE_UNKNOWN;
  struct stat st;
  int from_stdin = name == zs_stdin_arg;
  if (!from_stdin && stat (name, &st) == 0 && S_ISREG (st.st_mode)) size = (unsigned long long) st.st_size;
  if (!zs.getCParams) return;
  ZSTD_compressionParameters cp = zs.getCParams (level, size, dict_size);
  if (from_stdin) name = "/*stdin*\\";
  if (size != ZSTD_CONTENTSIZE_UNKNOWN) fprintf (stderr, "%s (%llu bytes)\n", name, size);
  else fprintf (stderr, "%s (src size unknown)\n", name);
  fprintf (stderr, " - windowLog     : %u\n", cp.windowLog);
  fprintf (stderr, " - chainLog      : %u\n", cp.chainLog);
  fprintf (stderr, " - hashLog       : %u\n", cp.hashLog);
  fprintf (stderr, " - searchLog     : %u\n", cp.searchLog);
  fprintf (stderr, " - minMatch      : %u\n", cp.minMatch);
  fprintf (stderr, " - targetLength  : %u\n", cp.targetLength);
  fprintf (stderr, " - strategy      : %s (%u)\n",
           (unsigned) cp.strategy < sizeof strategies / sizeof *strategies ? strategies[cp.strategy] : "?",
           (unsigned) cp.strategy);
}

/* An option zstd does not know, with its usage unless -q. */
static const char *zs_name;     /* the name this was run by, for the usage */

static int
zs_help (void)
{
  printf ("Usage: %s [OPTIONS...] [INPUT... | -] [-o OUTPUT]\n"
          "Compress or decompress the INPUT files, or standard input when there is none.\n\n"
          "  -d, --decompress  decode zstd, gzip, xz, lzma and lz4 frames in sequence\n"
          "  -t, --test        check all frames and discard the output\n"
          "  --format=FORMAT   encode as zstd, gzip, xz, lzma or lz4\n"
          "  -c, --stdout      write to standard output\n"
          "  -o OUTPUT         write to OUTPUT\n"
          "  --[no-]sparse     skip runs of zeros while decoding to a file\n"
          "  --output-dir-flat DIR  put each result in DIR\n"
          "  --output-dir-mirror DIR  keep the input paths below DIR\n"
          "  -# , --fast[=#]   level 1 to 19 (3), or a faster one; --ultra allows 22\n"
          "  -f, --force       replace outputs and read links\n"
          "  -k, --keep        keep the input (the default); --rm removes it\n"
          "  --filelist FILE   read more input names, one per line\n"
          "  -r                go through directories\n"
          "  -l, --list        show what compressed files hold\n"
          "  -D DICT           use a dictionary; --train FILES makes one\n"
          "  --patch-from=REF  use REF as the text to refer to\n"
          "  --long[=#], --zstd=..., -T#, -M#\n"
          "                    window, parameters, threads and memory limit\n"
          "  -C, --[no-]check  write or verify zstd checksums\n"
          "  --trace FILE      append zstd frame statistics to FILE\n"
          "  --[no-]progress   turn decoder progress messages on or off\n"
          "  -p                prompt and read one byte on completion\n"
          "  -q, -v            fewer or more messages\n"
          "  -T#, --threads=#, --single-thread  choose the requested worker count\n"
          "  -h, -H, --help    this help\n"
          "  -V, --version     the version\n", zs_name);
  return fflush (stdout) ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

static int
zs_bad_option (const char *option, int display)
{
  if (display >= 1) fprintf (stderr, "Incorrect parameter: %s \n", option);
  if (display >= 2)
    fprintf (stderr, "Compress or decompress the INPUT files, or standard input when there is none or it is `-'.\n\n"
             "Usage: %s [OPTIONS...] [INPUT... | -] [-o OUTPUT]\n\n"
             "`%s --help' lists the options.\n", zs_name, zs_name);
  return EXECUTION_FAILURE;
}

/* A file argument occupies the next word even when other option
   letters follow in the same group. */
static int
zs_following_arg (WORD_LIST **words, const char **value, int display)
{
  WORD_LIST *next = (*words)->next;
  if (!next || next->word->word[0] == '-')
    {
      if (display >= 1)
        fputs (next ? "error: command cannot be separated from its argument by another command \n"
                    : "error: missing command argument \n", stderr);
      return -1;
    }
  *value = next->word->word;
  *words = next;
  return 0;
}

/* -V/--version, as zstd 1.5. Display level starts at 2: below that (-q)
   only the number is printed; -v (3 or more) adds the formats line.
   The caller exits as soon as -V is seen, so a later -q is not applied. */
static int
zs_show_version (int display)
{
  if (display < 2)
    {
      puts ("1.5.7");
      return EXECUTION_SUCCESS;
    }
  puts ("*** Zstandard CLI (64-bit) v1.5.7, by Yann Collet ***");
  if (display >= 3)
    puts ("*** supports: zstd, zstd legacy v0.5+, gzip, lz4, lzma, xz ");
  return EXECUTION_SUCCESS;
}

static int
zs_compare_names (const void *a, const void *b)
{
  return strcmp (*(char *const *) a, *(char *const *) b);
}

/* With --output-dir-flat, input files of the same name in different
   directories make the same output: say which. */
static void
zs_same_names (int n)
{
  const char **base = zs_display >= 2 ? malloc (n * sizeof *base) : NULL;
  if (!base) return;
  for (int i = 0; i < n; i++)
    {
      const char *slash = strrchr (zs_names[i], '/');
      base[i] = slash ? slash + 1 : zs_names[i];
    }
  qsort (base, n, sizeof *base, zs_compare_names);
  for (int i = 1; i < n; i++)
    if (!strcmp (base[i - 1], base[i]))
      fprintf (stderr, "WARNING: Two files have same filename: %s\n", base[i]);
  free (base);
}

static int
zs_benchmark (int first, int last, unsigned seconds)
{
  int status = 0;
  if (!zs_nnames || zs_stdin_input)
    {
      builtin_error ("benchmark requires named input files");
      return 1;
    }
  for (int i = 0; i < zs_nnames; i++)
    {
      const char *name = zs_names[i];
      unsigned char *src;
      size_t len;
      if (zs_slurp (name, &src, &len) < 0) { status = 1; continue; }
      size_t capacity = ZSTD_compressBound (len);
      void *encoded = capacity ? malloc (capacity) : NULL;
      void *decoded = malloc (len ? len : 1);
      if (!encoded || !decoded)
        {
          builtin_error ("%s: cannot allocate benchmark buffers", name);
          status = 1;
        }
      else for (int level = first; level <= last; level++)
        {
          double enc = 0, dec = 0;
          unsigned long iterations = 0;
          size_t size;
          do
            {
              double start = zs_now ();
              size = ZSTD_compress (encoded, capacity, src, len, level);
              double middle = zs_now ();
              if (ZSTD_isError (size) ||
                  ZSTD_decompress (decoded, len, encoded, size) != len)
                break;
              enc += middle - start;
              dec += zs_now () - middle;
              iterations++;
            }
          while (enc + dec < seconds);
          if (!iterations || ZSTD_isError (size) || memcmp (decoded, src, len))
            {
              builtin_error ("%s: benchmark round-trip failed", name);
              status = 1;
              break;
            }
          if (zs_display >= 1)
            fprintf (stderr, " |-%-18s : %9zu -> %9zu (x%.3f), %7.2f MB/s, %6.1f MB/s  %d#\n",
                     name, len, size, (double) len / size,
                     enc > 0 ? len / 1e6 * iterations / enc : 0,
                     dec > 0 ? len / 1e6 * iterations / dec : 0, level);
        }
      free (src);
      free (encoded);
      free (decoded);
    }
  return status;
}

/* The work, shared with zstdcat. */
static int
zs_run (WORD_LIST *list, int cat_mode)
{
  struct zs_opts o = { .format = &zs_formats[0], .level = ZS_DEFAULT_LEVEL, .decompress = cat_mode, .to_stdout = cat_mode,
                       .force = cat_mode, .check = 1, .stream_size = -1, .pass_through = cat_mode ? 1 : -1 };
  WORD_LIST *l; int status = EXECUTION_SUCCESS, nfiles = 0, list_mode = 0, ultra = 0, verbose = 0, train = 0, show_cparams = 0;
  /* zstd's default display level. -q lowers it, -v raises it; -V reads it
     and returns (r86-a3-001). */
  int display = cat_mode ? 1 : 2, benchmark = 0, progress = 0;
  unsigned threads = 1;
  int single_thread = 0, thread_option = 0, logical = 0, force_console = 0;
  const char *encode_tuning = NULL;
  zs_name = cat_mode ? "zstdcat" : this_command_name && (!strcmp (this_command_name, "unzstd")
            || !strcmp (this_command_name, "zstdmt")) ? this_command_name : "zstd";
  if (!strcmp (zs_name, "zstdmt")) { thread_option = 1; threads = 0; }
  unsigned bench_end = 0, bench_seconds = 3;
  const char *dict_file = NULL; size_t maxdict = 112640; unsigned long_log = 0;
  zs_dict = NULL; zs_dict_size = 0; zs_prefix = 0; zs_memlimit = 0;
  zs_ldm = 0; zs_ldm_log = 0; zs_ncpar = 0; zs_cwlog = 0; zs_no_dictid = 0;
  zs_display = 2; zs_pause = 0;
  zs_tot_in = zs_tot_out = 0; zs_tot_files = 0; zs_nfiles = 0;
  /* ZSTD_CLEVEL: the default level, below the command line's. */
  const char *env_level = cat_mode ? NULL : getenv ("ZSTD_CLEVEL");
  if (env_level && *env_level)
    {
      char *end; long lv = strtol (env_level, &end, 10);
      if (*end || end == env_level || lv < -131072 || lv > INT_MAX)
        fprintf (stderr, "Ignore environment variable setting ZSTD_CLEVEL=%s: not a valid integer value \n", env_level);
      else o.level = lv > 22 ? 22 : (int) lv;
    }

  /* unzstd is zstd -d. It does not force standard output; -c still does.
     A later --compress selects compression. */
  if (this_command_name && !strcmp (this_command_name, "unzstd"))
    o.decompress = 1;

  /* Options count wherever they are, up to "--". The operands go into a
     list of their own, which the next run reuses. */
  static const char **words;
  int nwords = 1, nops = 0, nlists = 0, literal = INT_MAX;
  for (l = list; l; l = l->next) nwords++;
  const char **more = realloc (words, (size_t) nwords * sizeof *words);
  if (!more) { builtin_error ("%s", strerror (ENOMEM)); return EXECUTION_FAILURE; }
  words = more;
  for (l = list; l; l = l->next)
    {
      char *w = l->word->word; const char *p;
      if (w[0] != '-' || w[1] == 0) { words[nops++] = l->word->word; continue; }
      if (strcmp (w, "--") == 0)
        {
          literal = nops;
          while ((l = l->next)) words[nops++] = l->word->word;
          break;
        }
      if (!strcmp (w, "--trace") || !strncmp (w, "--trace=", 8))
        {
          const char *path;
          if (w[7]) path = w + 8;
          else if (zs_following_arg (&l, &path, display)) return EXECUTION_FAILURE;
          zs_trace_open (path);
          continue;
        }
      if (strcmp (w, "--rm") == 0) { o.remove = 1; continue; }
      if (strcmp (w, "--keep") == 0) { o.remove = 0; continue; }
      if (strcmp (w, "--force") == 0) { o.force = force_console = 1; continue; }
      if (strcmp (w, "--stdout") == 0) { o.to_stdout = 1; continue; }
      if (strcmp (w, "--decompress") == 0 || strcmp (w, "--uncompress") == 0)
        { list_mode = o.test = 0; o.decompress = 1; continue; }
      if (strcmp (w, "--compress") == 0) { list_mode = o.test = o.decompress = 0; continue; }
      if (strcmp (w, "--quiet") == 0) { o.quiet = 1; display--; continue; }
      if (!strcmp (w, "--progress")) { progress = 1; continue; }
      if (!strcmp (w, "--no-progress")) { progress = -1; continue; }
      if (strcmp (w, "--no-content-size") == 0) { o.no_content_size = 1; continue; }
      if (strcmp (w, "--content-size") == 0) { o.no_content_size = 0; continue; }
      if (strcmp (w, "--check") == 0) { o.check = 1; continue; }
      if (strcmp (w, "--no-check") == 0) { o.check = 0; continue; }
      if (strcmp (w, "--test") == 0) { list_mode = 0; o.test = 1; continue; }
      if (strcmp (w, "--list") == 0) { o.test = 0; list_mode = 1; continue; }
      if (!strncmp (w, "--format=", 9))
        {
          size_t k = 0;
          while (k < sizeof zs_formats / sizeof *zs_formats && strcmp (w + 9, zs_formats[k].name)) k++;
          if (k == sizeof zs_formats / sizeof *zs_formats) return zs_bad_option (w, display);
          o.format = &zs_formats[k];
          continue;
        }
      if (!strcmp (w, "--filelist") || !strncmp (w, "--filelist=", 11))
        {
          const char *file;
          if (w[10]) file = w + 11;
          else if (zs_following_arg (&l, &file, display)) return EXECUTION_FAILURE;
          /* List paths use the far end of the vector until all options
             have been read. Explicit operands always come first. */
          words[nwords - ++nlists] = file;
          continue;
        }
      if (!strcmp (w, "--exclude-compressed")) { o.exclude_compressed = 1; continue; }
      if (!strcmp (w, "--output-dir-flat") || !strncmp (w, "--output-dir-flat=", 18)
          || !strcmp (w, "--output-dir-mirror") || !strncmp (w, "--output-dir-mirror=", 20))
        {
          const char **dir = w[13] == 'm' ? &o.mirror : &o.output_dir;
          const char *equal = strchr (w, '=');
          if (equal) *dir = equal + 1;
          else if (zs_following_arg (&l, dir, display)) return EXECUTION_FAILURE;
          if (!**dir)
            {
              if (display >= 1)
                fprintf (stderr, "error: output dir cannot be empty string (did you mean to pass '.' instead?)\n");
              return EXECUTION_FAILURE;
            }
          continue;
        }
      if (!strncmp (w, "--stream-size=", 14))
        {
          unsigned v;
          if (zs_u32 (w + 14, &v)) return EXECUTION_FAILURE;
          o.stream_size = v; continue;
        }
      /* r83-a3-010: --[no-]pass-through copies input that is not zstd
         unchanged (or not), whatever -c and -f say; --no-dictID leaves
         the dictionary ID out of the frame header. */
      if (!strcmp (w, "--sparse")) { o.sparse = 1; continue; }
      if (!strcmp (w, "--no-sparse")) { o.sparse = -1; continue; }
      if (!strcmp (w, "--pass-through")) { o.pass_through = 1; continue; }
      if (!strcmp (w, "--no-pass-through")) { o.pass_through = 0; continue; }
      if (!strcmp (w, "--no-dictID")) { zs_no_dictid = 1; continue; }
      if (!strcmp (w, "--show-default-cparams")) { show_cparams = 1; continue; }
      /* Block, literal and scheduling tuning: libzstd's defaults stand, but
         a malformed size is zstd's error. */
      if (!strcmp (w, "--compress-literals") || !strcmp (w, "--no-compress-literals")
          || !strcmp (w, "--priority=rt"))
        continue;
      if (!strncmp (w, "--block-size=", 13) || !strncmp (w, "--target-compressed-block-size=", 31))
        {
          unsigned v;
          if (zs_u32 (strchr (w, '=') + 1, &v)) return EXECUTION_FAILURE;
          continue;
        }
      if (!strcmp (w, "--single-thread"))
        { single_thread = thread_option = 1; threads = 0; continue; }
      if (!strncmp (w, "--auto-threads=", 15))
        { logical = !strcmp (w + 15, "logical"); continue; }
      if (!strcmp (w, "--threads") || !strncmp (w, "--threads=", 10))
        {
          const char *arg;
          if (w[9]) arg = w + 10;
          else if (zs_following_arg (&l, &arg, display)) return EXECUTION_FAILURE;
          if (zs_u32 (arg, &threads)) return EXECUTION_FAILURE;
          thread_option = 1; single_thread = 0;
          continue;
        }
      if (!strcmp (w, "--asyncio") || !strcmp (w, "--no-asyncio")) continue;
      if (!strncmp (w, "--size-hint=", 12))
        {
          unsigned hint;
          if (zs_u32 (w + 12, &hint)) return EXECUTION_FAILURE;
          if (zs_ncpar < 16 && hint <= INT_MAX)
            {
              zs_cpar[zs_ncpar].p = ZSTD_c_srcSizeHint;
              zs_cpar[zs_ncpar++].v = (int) hint;
            }
          continue;
        }
      /* These tune the encoder only. A decoder accepts and validates
         them, but never starts compression workers. */
      if (!strcmp (w, "--rsyncable") || !strcmp (w, "--adapt") || !strncmp (w, "--adapt=", 8))
        {
          if (!strncmp (w, "--adapt=", 8))
            {
              const char *s = w + 8;
              for (;;)
                {
                  if (strncmp (s, "min=", 4) && strncmp (s, "max=", 4)) return zs_bad_option (w, display);
                  s += 4;
                  if (*s == '-') s++;
                  size_t digits = strspn (s, "0123456789");
                  if (!digits) return zs_bad_option (w, display);
                  s += digits;
                  if (!*s) break;
                  if (*s++ != ',') return zs_bad_option (w, display);
                }
            }
          encode_tuning = w;
          continue;
        }
      if (strcmp (w, "--ultra") == 0) { ultra = 1; continue; }
      /* The decoder's memory limit (r81-a3-008): --memory=N, --memlimit=N
         (or the value as the next word), and -MN below. As zstd reads
         them, other text after the name is a malformed value. */
      if (!strncmp (w, "--memory", 8) || !strncmp (w, "--memlimit", 10))
        {
          const char *v = w + (w[5] == 'o' ? 8 : 10);
          if (*v == '=') v++;
          else if (!*v && l->next) { l = l->next; v = l->word->word; }
          if (zs_u32 (v, &zs_memlimit)) return EXECUTION_FAILURE;
          continue;
        }
      /* --long[=N]: compression matches over a 2^N window (r82-a3-001),
         and allows the --ultra levels; a decoder without a memory limit
         takes windows up to 2^N (27 by default), as zstd. */
      if (!strncmp (w, "--long", 6) && (w[6] == 0 || w[6] == '='))
        {
          unsigned n = 27;
          if (w[6] && zs_u32 (w + 7, &n)) return EXECUTION_FAILURE;
          long_log = n ? n : 27;
          zs_ldm = 1; ultra = 1;
          continue;
        }
      if (!strncmp (w, "--zstd=", 7))
        {
          int e = zs_parse_cparams (w);
          if (e) return e == -11 ? 11 : EXECUTION_FAILURE;
          continue;
        }
      if (strcmp (w, "--verbose") == 0) { verbose++; display++; continue; }
      if (strcmp (w, "--help") == 0) return zs_help ();
      /* -V/--version with other options, then exit (r86-a3-001).
         --version=anything is not this option. */
      if (strcmp (w, "--version") == 0) return zs_show_version (display);
      if (strcmp (w, "--train") == 0) { train = 1; continue; }
      if (strncmp (w, "--maxdict=", 10) == 0)
        {
          char *end; unsigned long v = strtoul (w + 10, &end, 10);
          if (*end == 'K') { v <<= 10; end++; } else if (*end == 'M') { v <<= 20; end++; }
          if (*end == 'i' && end[1] == 'B') end += 2; else if (*end == 'B') end++;
          if (end == w + 10 || *end) { zs_u32 (w + 10, &(unsigned) { 0 }); return EXECUTION_FAILURE; }
          maxdict = v; continue;
        }
      if (strncmp (w, "--patch-from=", 13) == 0) { dict_file = w + 13; zs_prefix = 1; continue; }
      if (strncmp (w, "--fast", 6) == 0 && (w[6] == 0 || w[6] == '='))
        {
          /* --fast[=N]: the negative levels (x3-039). */
          char *end; long lv = w[6] ? strtol (w + 7, &end, 10) : 1;
          if (w[6] && (*end || end == w + 7 || lv < 1 || lv > 131072))
            return zs_bad_option (w, display);
          o.level = (int) -lv; continue;
        }
      if (w[1] == '-') return zs_bad_option (w, display);
      /* A leading number is a compression level, and the letters after it
         are more short options: -19c is -19 -c, as gzip and zstd 1.5 do
         (r86-a3-002). The same parse handles a level later in the word
         (-c19). A level above the maximum is lowered below, with a warning
         (r80-a3-005). Level 0 is libzstd's default, 3 (r81-a3-001). */
      for (p = w + 1; *p; p++)
        switch (*p)
          {
          case 'd': list_mode = o.test = 0; o.decompress = 1; break;
          case 'z': list_mode = o.test = o.decompress = 0; break;
          case 'c': o.to_stdout = 1; break;
          case 'f': o.force = force_console = 1; break;
          case 'k': o.remove = 0; break;
          case 'q': o.quiet = 1; display--; break;
          case 'v': verbose++; display++; break;
          case 'V':
            return zs_show_version (display);
          case 'h': case 'H': return zs_help ();
          case '0': case '1': case '2': case '3': case '4':
          case '5': case '6': case '7': case '8': case '9':
          case 'b': case 'e': case 'i': case 'B': case 'T': case 'M':
          case 'P': case 's': case 'p':
            {
              /* Stop after the count and its optional suffix. In
                 -M1MiBdc, d and c are still separate options. */
              if (*p == 'p' && (p[1] < '0' || p[1] > '9'))
                { zs_pause = 1; break; }
              int level = *p >= '0' && *p <= '9';
              const char *end;
              unsigned value;
              if (zs_count (p + !level, &value, &end))
                {
                  zs_pause = 0;
                  fprintf (stderr, "error: numeric value overflows 32-bit unsigned int \n");
                  return EXECUTION_FAILURE;
                }
              if (level || (*p == 'b' && end != p + 1)) o.level = value > 23 ? 23 : (int) value;
              if (*p == 'b') benchmark = 1;
              if (*p == 'e') bench_end = value;
              if (*p == 'i') bench_seconds = value;
              if (*p == 'M') zs_memlimit = value;
              if (*p == 'T') { threads = value; thread_option = 1; single_thread = 0; }
              p = end - 1;
              break;
            }
          case 'n': case 'S': break;  /* no effect on the decoded stream */
          case 'D':
            if (zs_following_arg (&l, &dict_file, display)) return EXECUTION_FAILURE;
            zs_prefix = 0; break;
          case 't': list_mode = 0; o.test = 1; break;
          case 'l': o.test = 0; list_mode = 1; break;
          case 'r': o.recursive = 1; break;
          case 'C': o.check = 1; break;
          case 'o':
            if (zs_following_arg (&l, &o.outname, display)) return EXECUTION_FAILURE;
            o.to_stdout = 0; break;
          default: return zs_bad_option ((char[]) { '-', *p, 0 }, display);
          }
    }
  if (encode_tuning && !o.decompress && !o.test && !list_mode)
    return zs_bad_option (encode_tuning, display);
  zs_display = display;
  /* zstd 1.5 skips a symbolic-link operand unless -f says to follow it
     (zstdcat implies -f): a warning each, and status 1 when no operand is
     left (r79-a3-010). A link to a FIFO is still read, as zstd reads it. */
  zs_free_names ();
  zs_stdin_input = !nops && !nlists;
  int operands = 0;
  for (int i = 0; i < nops; i++)
    {
      struct stat ls, fs; const char *w = words[i];
      int is_stdin = i < literal && !strcmp (w, "-"), r;
      if (!o.force && !is_stdin && lstat (w, &ls) == 0 && S_ISLNK (ls.st_mode)
          && !(stat (w, &fs) == 0 && S_ISFIFO (fs.st_mode)))
        {
          if (!o.quiet || verbose)
            fprintf (stderr, "Warning : %s is a symbolic link, ignoring \n", w);
          continue;
        }
      operands++;
      if (is_stdin) zs_stdin_input = 1;
      if (o.recursive && !is_stdin && stat (w, &fs) == 0 && S_ISDIR (fs.st_mode)) r = zs_walk (w, &o);
      else r = zs_add_name (is_stdin ? zs_stdin_arg : w);
      if (r < 0) status = EXECUTION_FAILURE;
    }
  for (int i = 1; i <= nlists; i++)
    if (zs_read_list (words[nwords - i], &o) < 0) return EXECUTION_FAILURE;
  if (nops && !operands && !nlists) return EXECUTION_FAILURE;
  if ((nops || nlists) && !zs_nnames)
    {
      if (zs_display >= 1) fprintf (stderr, "please provide correct input file(s) or non-empty directories -- ignored \n");
      return status;
    }
  nfiles = zs_nnames;
  zs_nfiles = nfiles ? nfiles : 1;
  /* As zstd, display level 2 drops to 1 when the output is standard
     output, so -c and a pipe print no summary unless -v (r99-a6-015). */
  if (!list_mode && !train && !o.test && zs_display == 2
      && (o.to_stdout || (o.outname && !strcmp (o.outname, "-"))
          || (!o.outname && (nfiles == 0 || (nfiles == 1 && zs_stdin_input)))))
    zs_display = 1;
  zs_progress = zs_display >= 1 && (progress > 0 ||
                (!progress && (o.decompress || o.test) && zs_display >= 2 && isatty (STDERR_FILENO)));
  zs_next_update = 0;
  if (display >= 3 && !list_mode) zs_welcome ();
  if (threads > 1 && o.decompress && !o.test && !list_mode && display >= 2)
    fprintf (stderr, "Warning : decompression does not support multi-threading\n");
  if (!thread_option && (!o.decompress || o.test || list_mode))
    threads = zs_default_workers (display);
  if (display >= 4 && !list_mode)
    {
      if (thread_option && !threads && !single_thread)
        {
          threads = zs_cpus (logical);
          fprintf (stderr, "Note: %u %s core(s) detected \n", threads, logical ? "logical" : "physical");
        }
      fprintf (stderr, "Compressing with %u worker threads \n", threads);
    }
  /* As zstd: above 19 without --ultra, or above 22 with it, is lowered
     to that maximum with a warning. */
  if (o.level > (ultra ? 22 : 19))
    {
      int max = ultra ? 22 : 19;
      if (!o.quiet || env_level) fprintf (stderr, "Warning : compression level higher than max, reduced to %d \n", max);
      o.level = max;
    }
  /* zstdcat follows links and passes plain input through by default,
     but console input still needs an explicit force option. Reject it
     before opening any output, even when '-' follows named inputs. */
  if (!force_console && zs_stdin_input && !list_mode && !train && !benchmark)
    {
      int console_in = isatty (STDIN_FILENO);
      if (console_in || (!o.decompress && !o.test && !o.to_stdout && !o.outname && isatty (STDOUT_FILENO)))
        {
          if (zs_display >= 1)
            fprintf (stderr, "%s is a console, aborting\n", console_in ? "stdin" : "stdout");
          return EXECUTION_FAILURE;
        }
    }
  zs_ldm_log = long_log;
  if (!zs_cwlog && zs_ldm) zs_cwlog = long_log;
  if (long_log > 31 && (o.decompress || o.test) && !list_mode && !train)
    {
      fprintf (stderr, "zstd: error 11 : Parameter is out of bound \n");
      return 11;
    }
  if (!zs_memlimit && long_log) zs_memlimit = 1u << (long_log & 31);
  if (zs_memlimit && zs_memlimit < 1024 && (o.decompress || o.test) && !list_mode && !train)
    {
      /* Below libzstd's smallest window: zstd's own error and status. */
      fprintf (stderr, "zstd: error 11 : Parameter is out of bound \n");
      return 11;
    }
  if (benchmark)
    {
      unsigned max = ultra ? 22 : 19;
      if (bench_end > max) bench_end = max;
      int last = (int) bench_end > o.level && bench_end ? (int) bench_end : o.level;
      return zs_benchmark (o.level, last, bench_seconds);
    }
  if (zs_load () < 0) return EXECUTION_FAILURE;
  if (train)
    {
      if (maxdict < 256 || maxdict > (1UL << 30))
        { builtin_error ("--maxdict=%zu: invalid dictionary size", maxdict); return EX_USAGE; }
      return zs_train (o.outname ? o.outname : "dictionary", maxdict, o.quiet);
    }
  if (list_mode) return zs_list (verbose);
  if (show_cparams && o.decompress && !o.test)
    {
      fprintf (stderr, "error : can't use --show-default-cparams in decompression mode \n");
      return EXECUTION_FAILURE;
    }
  if (show_cparams && !o.decompress && !o.test)
    {
      struct stat ds;
      size_t dict_size = dict_file && stat (dict_file, &ds) == 0 ? (size_t) ds.st_size : 0;
      if (!nfiles) zs_show_cparams (zs_stdin_arg, o.level, dict_size);
      for (int i = 0; i < nfiles; i++) zs_show_cparams (zs_names[i], o.level, dict_size);
    }
  if (!o.decompress && !o.test && (zs_ldm || zs_ncpar))
    {
      /* Settings libzstd refuses fail before any output, as in zstd. */
      ZSTD_CStream *cs = zs.createCStream ();
      if (!cs) { builtin_error ("%s", strerror (ENOMEM)); return EXECUTION_FAILURE; }
      size_t r = zs.initCStream (cs, o.level);
      if (!zs.isError (r)) r = zs_set_cparams (cs);
      zs.freeCStream (cs);
      if (zs.isError (r))
        {
          fprintf (stderr, "zstd: error 11 : Parameter is out of bound \n");
          return 11;
        }
    }
  if (!o.test && o.remove && zs_display >= 3
      && (o.to_stdout || (!o.outname && zs_stdin_input && nfiles <= 1)))
    fprintf (stderr, "Note: src files are not removed when output is stdout \n");
  if (dict_file)
    {
      if (zs_prefix && nfiles > 1)
        {
          if (zs_display >= 1) fprintf (stderr, "error : can't use --patch-from=# on multiple files \n");
          return EXECUTION_FAILURE;
        }
      /* A dictionary (or --patch-from reference) that cannot be found is
         zstd's error 31, before any input is read (r99-a6-007). */
      struct stat ds;
      if (stat (dict_file, &ds) < 0)
        {
          if (zs_display >= 1)
            fprintf (stderr, "zstd: error 31 : Stat failed on dictionary file %s: %s \n", dict_file, strerror (errno));
          return 31;
        }
      if (!(zs_prefix ? zs.CCtx_refPrefix && zs.DCtx_refPrefix : zs.CCtx_loadDictionary && zs.DCtx_loadDictionary))
        { builtin_error ("%s: dictionaries are not in this zstd library", dict_file); return EXECUTION_FAILURE; }
      if (zs_slurp (dict_file, &zs_dict, &zs_dict_size) < 0) return EXECUTION_FAILURE;
    }
  if (o.to_stdout && nfiles > 1 && !o.test)
    {
      if (zs_display >= 3)
        fprintf (stderr, "zstd: WARNING: all input files will be processed and concatenated into stdout. \n"
                 "The concatenated output CANNOT regenerate original file names nor directory structure. \n");
      zs_describe_output (&o, 1, 0);
    }
  if (o.outname && !o.to_stdout && nfiles > 1 && !o.test)
    status = zs_concat (&o);
  else
    {
      int r = 0;
      for (int i = 0; r >= -1 && i < (nfiles ? nfiles : 1); i++)
        {
          zs_current = i + 1;
          if ((r = zs_one (nfiles ? zs_names[i] : zs_stdin_arg, &o)) < 0) status = -r;
        }
      if (r >= -1 && o.output_dir && !o.mirror && nfiles > 1) zs_same_names (nfiles);
      if (r >= -1) zs_summary_total (o.decompress || o.test);
    }
  if (fflush (stdout) == EOF) status = EXECUTION_FAILURE;
  free (zs_dict); zs_dict = NULL;
  return status;
}

int
bashos_zstd_run (WORD_LIST *list, int cat_mode)
{
  int status = zs_run (list, cat_mode);
  if (zs_trace) { fclose (zs_trace); zs_trace = NULL; }
  if (zs_pause && status <= 1)
    {
      char c;
      fflush (stdout);
      fprintf (stderr, "Press enter to continue... \n");
      while (read (STDIN_FILENO, &c, 1) < 0 && errno == EINTR && !bos_program_is_dead ()) QUIT;
    }
  return status;
}

int
zstd_builtin (WORD_LIST *list)
{
  /* -V/--version, including with other options, is handled in the
     option loop (r86-a3-001). A lone -V is that same path. */
  return bashos_zstd_run (list, 0);
}

char *zstd_doc[] = {
  "Compress or decompress files with zstd.",
  "",
  "Compresses each FILE to FILE.zst, or with -d decompresses FILE.zst to",
  "FILE. Uses linked libzstd (BASHOS_ZSTD_LIB overrides it at run time).",
  "The source is kept unless --rm, an existing",
  "target is overwritten only with -f or after a yes to the question zstd",
  "asks (-q refuses without asking), and the target takes the source's",
  "mode and modification time. \"-\" reads stdin and writes stdout.",
  "With no FILE, read standard input. -dcf passes unrecognized input through.",
  "",
  "  -1 .. -19    compression level (default 3; -0 is the default too).",
  "               Other short options may follow in the same word (-19c).",
  "  -b[N]        benchmark compression and decompression at level N",
  "  -eN, -iN     benchmark through level N, for N seconds per level",
  "  -d           decompress zstd, gzip, xz, lzma and lz4, even in the same file",
  "  --format=FORMAT   select one of those formats for compression",
  "  -c           write to standard output, keep the source",
  "  -o OUT       name the target; several inputs all go into OUT, with -f or a yes",
  "  --[no-]sparse  seek over zeros when decoding (automatic on existing regular files)",
  "  --output-dir-flat DIR   collect output files in DIR",
  "  --output-dir-mirror DIR   recreate input subdirectories in DIR",
  "  -D DICT      compress or decompress with a dictionary",
  "  --train FILE...  build a dictionary from sample files (-o DICT, --maxdict=N)",
  "  --patch-from=REF  compress relative to REF; decompressing needs REF too",
  "  -lv          per-file details: frames, window, sizes, checksum",
  "  -f           overwrite an existing target",
  "  -k, --rm     keep (the default) or remove the source after success",
  "  --trace FILE   append native frame statistics to FILE",
  "  --[no-]progress  turn decoder progress messages on or off",
  "  -p           prompt and read one byte on completion",
  "  -q, -v       quieter or more verbose. Each finished file is reported",
  "               on stderr (one total for several; with -c only with -v);",
  "               -q prints only errors",
  "  -V, --version  print the version and exit. -qV prints 1.5.7;",
  "               -vV also lists supported formats. Later arguments are ignored.",
  "  --fast[=N]   a faster, negative level (-N); --ultra allows -20..-22,",
  "               which are otherwise lowered to 19 with a warning",
  "ZSTD_CLEVEL in the environment sets the default level.",
  "  -t, --test   decode each FILE and discard the output",
  "  -l, --list   print a table of the frames in each FILE",
  "  --filelist FILE  read input names from FILE after the named operands",
  "  -r           compress (or with -d decompress) the files below a directory",
  "  -C, --[no-]check  write or verify zstd checksums (the default)",
  "  -T#, --threads=#, --single-thread  worker options (decoding is serial)",
  "  -MLIMIT, --memory=LIMIT  decode no window larger than LIMIT bytes",
  "               (K and M suffixes; 128M by default, 2^N with --long=N)",
  "  --long[=N]  compress with long-distance matching over a 2^N window",
  "               (27 by default); a window above 2^27 needs --long=N to decode",
  "  --zstd=wlog=N[,clog=N,...]  set advanced compression parameters",
  "  --[no-]content-size  record the size of a regular input file (the default)",
  "  --[no-]pass-through  copy unrecognized input as it is (the default",
  "               only with -dcf)",
  "  --no-dictID  leave the dictionary ID out of each frame (with -D)",
  "  --show-default-cparams  print the parameters each FILE is compressed with",
  "",
  "Streams use bounded memory; decoder windows are limited to 128 MiB",
  "unless -M or --long raises the limit.",
  "Named output is published atomically after successful completion.",
  "Exit status: 0, or 1 if any file failed; 11 on a compression error such",
  "as a --stream-size mismatch, 31 when the dictionary is missing.",
  (char *)NULL
};

struct builtin zstd_struct = {
  "zstd", zstd_builtin, BUILTIN_ENABLED, zstd_doc, "zstd [-1..-19] [-d|-t|-l] [-c] [-f] [-k|--rm] [-r] [-o OUT] [FILE...]", 0
};
