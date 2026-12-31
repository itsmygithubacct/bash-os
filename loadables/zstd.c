/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* Frame listing, compression controls and dictionary training adapted from
 * Zstandard 1.5.7 programs/fileio.c, programs/zstdcli.c and programs/dibio.c.
 * The file list size limit follows programs/util.c and decode-only benchmark
 * sizing follows programs/benchzstd.c from that release.
 *
 * BSD License
 *
 * For Zstandard software
 *
 * Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 *  * Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 *
 *  * Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 *  * Neither the name Facebook, nor Meta, nor the names of its contributors may
 *    be used to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
 * ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* zstd.c — zstd(1) as a bash builtin, using the linked libzstd.
 *
 * The linked library also works in a fully static executable. An explicit
 * BASHOS_ZSTD_LIB override loads a compatible library with dlopen/dlsym;
 * an unavailable override fails without affecting the shell. Files
 * stream through fixed-size buffers. Decoder windows are limited to 128 MiB
 * unless -M/--memory or --long names another limit;
 * named output is published atomically only after the entire stream succeeds.
 *
 *   zstd [-1..-19] [-d|-t|-l] [-c] [-f] [-k|--rm] [-r] [-o OUT] [FILE...]
 *   zstdcat [FILE...]                   = zstd -dcf  (loadables/zstdcat.c)
 *
 * Keep the source unless --rm. Replace existing files with -f or consent.
 * FILE.zst is the target of FILE and FILE that of FILE.zst; "-" is stdin to
 * stdout; -c writes to stdout; -o names one destination. A single file's
 * target gets the source's mode and mtime. Fatal errors carry zstd's status.
 *
 * Copyright (c) 2026 bash_linux contributors
 * MIT License — full text in the repository's LICENSE file.
 */
#ifndef _POSIX_C_SOURCE
# define _POSIX_C_SOURCE 200809L
#endif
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
#define ZDICT_STATIC_LINKING_ONLY
#include <zdict.h>
#include <zlib.h>
#include <lzma.h>
/* The standalone harnesses compile from the source tree, even after a
   small build that did not stage the LZ4 helper. */
#if __has_include ("_lz4/lz4frame.h")
# include "_lz4/lz4frame.h"
# include "_lz4/lz4.h"
#else
# include "_lz4_lz4frame.h"
# include "_lz4_lz4.h"
#endif
#include <limits.h>
#include <stdint.h>
#include <sys/stat.h>
#include <dirent.h>
#include <time.h>
#include "loadables.h"
#include "read-all.h"
#include "clock.h"
#include "byte-order.h"
#include "zstd-lz4-bench.h"
#include "order.h"
#include "utility-signal.h"
#include "write-all.h"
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
  ZSTD_CStream *(*createCStream) (void);
  size_t (*initCStream) (ZSTD_CStream *, int);
  size_t (*compressStream2) (ZSTD_CStream *, zs_outbuf *, zs_inbuf *, ZSTD_EndDirective);
  ZSTD_frameProgression (*progression) (const ZSTD_CCtx *);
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
  unsigned long long (*getFrameContentSize) (const void *, size_t);
  /* Dictionaries (-D, --train) and --patch-from; optional in an override. */
  size_t (*CCtx_loadDictionary) (ZSTD_CCtx *, const void *, size_t);
  size_t (*DCtx_loadDictionary) (ZSTD_DCtx *, const void *, size_t);
  size_t (*CCtx_refPrefix) (ZSTD_CCtx *, const void *, size_t);
  size_t (*DCtx_refPrefix) (ZSTD_DCtx *, const void *, size_t);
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
static int zs_ldm, zs_adapt, zs_min_level, zs_max_level;
static unsigned zs_workers;
static const char **zs_words;
static struct stat zs_dict_stat;
static unsigned zs_ldm_log;
static struct { ZSTD_cParameter p; int v; } zs_cpar[24];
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
static size_t zs_name_bytes;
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
  lib = getenv ("BASHOS_ZSTD_LIB");             /* an override, and how the tests simulate absence */
  if (lib == NULL || *lib == 0)
    {
      zs.createCStream = ZSTD_createCStream;
      zs.initCStream = ZSTD_initCStream;
      zs.compressStream2 = ZSTD_compressStream2;
      zs.progression = ZSTD_getFrameProgression;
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
      zs.getFrameContentSize = ZSTD_getFrameContentSize;
      zs.CCtx_loadDictionary = ZSTD_CCtx_loadDictionary;
      zs.DCtx_loadDictionary = ZSTD_DCtx_loadDictionary;
      zs.CCtx_refPrefix = ZSTD_CCtx_refPrefix;
      zs.DCtx_refPrefix = ZSTD_DCtx_refPrefix;
      zs.getCParams = ZSTD_getCParams;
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
  ZS_SYM (compressStream2, "ZSTD_compressStream2");
  *(void **) &zs.progression = dlsym (h, "ZSTD_getFrameProgression");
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
  ZS_SYM (getFrameContentSize, "ZSTD_getFrameContentSize");
#undef ZS_SYM
  *(void **) &zs.DCtx_setMaxWindowSize = dlsym (h, "ZSTD_DCtx_setMaxWindowSize");
  *(void **) &zs.CCtx_loadDictionary = dlsym (h, "ZSTD_CCtx_loadDictionary");
  *(void **) &zs.DCtx_loadDictionary = dlsym (h, "ZSTD_DCtx_loadDictionary");
  *(void **) &zs.CCtx_refPrefix = dlsym (h, "ZSTD_CCtx_refPrefix");
  *(void **) &zs.DCtx_refPrefix = dlsym (h, "ZSTD_DCtx_refPrefix");
  *(void **) &zs.getCParams = dlsym (h, "ZSTD_getCParams");
  zs.handle = h;
  return 0;
}

/* An output that several files share, and why a small write to it failed: that
   is found when it is closed. */
static int zs_shared, zs_lost;

/* Returns 0, -1, or -70: zstd ends with its error 70 when it cannot write a
   block, but only fails the file when the last, small write is refused. */
static int
zs_write_all (int fd, const unsigned char *b, size_t n, const char *name)
{
  if (bos_write_all (fd, b, n) == 0) return 0;
  const char *why = strerror (errno);
  if (n < 4096 && zs_shared) { zs_lost = errno; return 0; }
  if (n < 4096) { ZS_ERR ("%s: %s \n", name, why); return -1; }
  ZS_ERR ("error 70 : Write error : cannot write block : %s \n", why);
  return -70;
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
  if ((*buf = (unsigned char *) bos_read_file (name, 128u << 20, len))) return 0;
  builtin_error ("%s: %s", name, strerror (errno));
  return -1;
}

enum zs_trainer { ZS_FASTCOVER = 1, ZS_COVER, ZS_LEGACY };
struct zs_training {
  ZDICT_fastCover_params_t params;
  unsigned selectivity;
};

static int zs_count (const char *, unsigned *, const char **);

static int
zs_train_options (struct zs_training *t, int method, const char *s)
{
  ZDICT_fastCover_params_t *p = &t->params;
  *p = (ZDICT_fastCover_params_t) { 0 };
  if (!*s) return 0;
  if (*s++ != '=') return -1;
  for (;;)
    {
      const char *key = s;
      size_t len = strcspn (s, "=,");
      unsigned v = 1;
      s += len;
#define KEY(k) (len == sizeof (k) - 1 && !memcmp (key, k, len))
      if (*s == '=')
        {
          if (zs_count (s + 1, &v, &s)) return -1;
        }
      else if (!KEY ("shrink")) return -1;
      if (method == ZS_LEGACY)
        {
          if (!KEY ("s") && !KEY ("selectivity")) return -1;
          t->selectivity = v;
        }
      else if (KEY ("k")) p->k = v;
      else if (KEY ("d")) p->d = v;
      else if (KEY ("steps")) p->steps = v;
      else if (KEY ("split")) p->splitPoint = v / 100.;
      else if (KEY ("shrink")) { p->shrinkDict = 1; p->shrinkDictMaxRegression = v; }
      else if (method == ZS_FASTCOVER && KEY ("f")) p->f = v;
      else if (method == ZS_FASTCOVER && KEY ("accel")) p->accel = v;
      else return -1;
#undef KEY
      if (!*s) return 0;
      if (*s++ != ',') return -1;
    }
}

static size_t
zs_make_dict (struct zs_training *t, int method, void *dict, size_t cap,
              unsigned char *all, size_t *sizes, unsigned count)
{
  ZDICT_fastCover_params_t p = t->params;
  size_t r;
  if (method == ZS_LEGACY)
    {
      ZDICT_legacy_params_t legacy = { .selectivityLevel = t->selectivity, .zParams = p.zParams };
      return ZDICT_trainFromBuffer_legacy (dict, cap, all, sizes, count, legacy);
    }
  if (method == ZS_COVER)
    {
      ZDICT_cover_params_t c = { .k = p.k, .d = p.d, .steps = p.steps, .nbThreads = p.nbThreads,
        .splitPoint = p.splitPoint, .shrinkDict = p.shrinkDict,
        .shrinkDictMaxRegression = p.shrinkDictMaxRegression, .zParams = p.zParams };
      if (c.k && c.d) return ZDICT_trainFromBuffer_cover (dict, cap, all, sizes, count, c);
      r = ZDICT_optimizeTrainFromBuffer_cover (dict, cap, all, sizes, count, &c);
      if (zs_display >= 2 && !ZDICT_isError (r))
        fprintf (stderr, "k=%u\nd=%u\nsteps=%u\nsplit=%u\n", c.k, c.d, c.steps, (unsigned) (100 * c.splitPoint));
    }
  else
    {
      if (p.k && p.d) return ZDICT_trainFromBuffer_fastCover (dict, cap, all, sizes, count, p);
      r = ZDICT_optimizeTrainFromBuffer_fastCover (dict, cap, all, sizes, count, &p);
      if (zs_display >= 2 && !ZDICT_isError (r))
        fprintf (stderr, "k=%u\nd=%u\nf=%u\nsteps=%u\nsplit=%u\naccel=%u\n",
                 p.k, p.d, p.f, p.steps, (unsigned) (100 * p.splitPoint), p.accel);
    }
  return r;
}

static int zs_save_dict (const char *, const unsigned char *, size_t);

/* Shuffle before taking a bounded sample, so the start of a directory
   doesn't dominate the dictionary. Size once and load directly into it. */
static int
zs_train (const char *out, unsigned maxdict, unsigned block, int method, struct zs_training *t)
{
  uint32_t seed = 0xfd2fb528;
  size_t limit = method == ZS_FASTCOVER ? 128u << 20 : 32u << 20;
  size_t count = 0, total = 0, used = 0;
  unsigned n = 0;
  int rc = 1, large = 0;
  if (block > ZS_CHUNK || maxdict > (32u << 20) || t->params.f > 24 || t->params.steps > 10000)
    { ZS_ERR ("dictionary parameters exceed training limits \n"); return 1; }
  if (zs_memlimit)
    {
      if (zs_display >= 2)
        fprintf (stderr, "!  Warning : setting manual memory limit for dictionary training data at %u MB \n", zs_memlimit >> 20);
      if (limit > zs_memlimit) limit = zs_memlimit;
    }
  for (int i = zs_nnames - 1; i > 0; i--)
    {
      seed = seed * 2654435761u ^ 2246822519u;
      seed = (seed << 13) | (seed >> 19);
      unsigned j = (seed >> 5) % (i + 1);
      char *tmp = zs_names[i]; zs_names[i] = zs_names[j]; zs_names[j] = tmp;
    }
  for (int i = 0; i < zs_nnames; i++)
    {
      struct stat st;
      if (stat (zs_names[i], &st) || !S_ISREG (st.st_mode) || st.st_size <= 0) continue;
      size_t bytes = (size_t) st.st_size;
      if (!block && bytes > ZS_CHUNK)
        { large |= bytes > 2 * ZS_CHUNK; bytes = ZS_CHUNK; }
      if (bytes > SIZE_MAX - total) return 1;
      total += bytes;
      count += block ? 1 + (bytes - 1) / block : 1;
    }
  if (large && zs_display >= 2)
    fputs ("!  Warning : some sample(s) are very large \n"
           "!  Note that dictionary is only useful for small samples. \n"
           "!  As a consequence, only the first 131072 bytes of each sample are loaded \n", stderr);
  if (count < 5)
    {
      if (zs_display >= 2)
        fputs ("!  Warning : nb of samples too low for proper processing ! \n"
               "!  Please provide _one file per sample_. \n"
               "!  Alternatively, split files into fixed-size blocks representative of samples, with -B# \n", stderr);
      fputs ("Error 14 : nb of samples too low\n", stderr);
      return 14;
    }
  if (total < 8UL * maxdict && zs_display >= 2)
    fputs ("!  Warning : data size of samples too small for target dictionary size \n"
           "!  Samples should be about 100x larger than target dictionary size \n", stderr);
  if (total > limit && zs_display >= 1)
    fprintf (stderr, "Training samples set too large (%zu MB); training on %zu MB only...\n", total >> 20, limit >> 20);
  if (limit > total) limit = total;
  if (count > (1u << 22)) count = 1u << 22;
  size_t *sizes = malloc (count * sizeof *sizes);
  unsigned char *all = malloc (limit), *dict = malloc (maxdict ? maxdict : 1);
  if (!sizes || !all || !dict) { builtin_error ("out of memory"); goto done; }
  for (int i = 0; i < zs_nnames && n < count && used < limit; i++)
    {
      struct stat st;
      const char *name = zs_names[i];
      if (stat (name, &st) || !S_ISREG (st.st_mode) || st.st_size <= 0) continue;
      FILE *f = fopen (name, "rb");
      if (!f) { ZS_ERR ("%s: %s \n", name, strerror (errno)); rc = 10; goto done; }
      if (zs_display >= 2 && !n) fprintf (stderr, "Loading %s...       \r", name);
      size_t left = (size_t) st.st_size;
      while (left && n < count)
        {
          size_t take = block ? block : ZS_CHUNK;
          if (take > left) take = left;
          if (take > limit - used) break;
          if (bos_fread (all + used, 1, take, f) != take)
            { fclose (f); ZS_ERR ("Pb reading %s \n", name); rc = 11; goto done; }
          used += take; sizes[n++] = take; left -= take;
          if (!block) break;
        }
      fclose (f);
    }
  if (zs_display >= 2) fprintf (stderr, "\r%79s\r", "");
  if (!n) { ZS_ERR ("no samples fit the memory limit \n"); goto done; }
  size_t r = zs_make_dict (t, method, dict, maxdict, all, sizes, n);
  if (ZDICT_isError (r))
    {
      if (zs_display >= 1) fprintf (stderr, "dictionary training failed : %s \n", ZDICT_getErrorName (r));
      goto done;
    }
  if (zs_display >= 2) fprintf (stderr, "Save dictionary of size %zu into file %s \n", r, out);
  rc = zs_save_dict (out, dict, r);
done:
  free (all); free (sizes); free (dict);
  return rc;
}

/* One entry per parameter, including repeated --size-hint and --zstd.
   Keep the bound independent of the number of command line arguments. */
static void
zs_param (ZSTD_cParameter p, int v)
{
  int i = 0;
  while (i < zs_ncpar && zs_cpar[i].p != p) i++;
  if (i == zs_ncpar)
    {
      if ((size_t) i == sizeof zs_cpar / sizeof *zs_cpar) return;
      zs_ncpar++;
    }
  zs_cpar[i].p = p; zs_cpar[i].v = v;
}

struct zs_adaptation {
  unsigned calls, blocked, job;
  double next;
  ZSTD_frameProgression last;
};

/* Only change level between jobs, after every worker has had work.
   A full input queue with a draining output queue calls for more speed. */
static size_t
zs_adapt_level (ZSTD_CCtx *cs, struct zs_adaptation *a, int *level, int blocked)
{
  a->calls++;
  a->blocked += blocked;
  double now = bos_now_seconds ();
  if (now < a->next) return 0;
  a->next = now + 1. / 6;
  ZSTD_frameProgression p = zs.progression (cs);
  if (p.currentJobID <= a->job) return 0;
  int change = 0;
  if (p.currentJobID > zs_workers + 1)
    {
      unsigned long long packed = p.produced - a->last.produced;
      unsigned long long sent = p.flushed - a->last.flushed;
      if (!a->blocked || (!p.nbActiveWorkers && p.consumed == a->last.consumed) || packed > sent + sent / 8)
        change = 1;
      else if (a->blocked > a->calls / 8 && sent + sent / 32 > packed)
        change = -1;
    }
  a->job = p.currentJobID; a->last = p; a->calls = a->blocked = 0;
  if (!change) return 0;
  int next = *level + change;
  if (!next) next += change;
  if (next < zs_min_level || next > zs_max_level) return 0;
  *level = next;
  return zs.CCtx_setParameter (cs, ZSTD_c_compressionLevel, next);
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
static int zs_bad_option (const char *, int);

static int
zs_parse_cparams (const char *arg, int display)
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
      zs_param (keys[k].p, (int) v);
      if (keys[k].p == ZSTD_c_windowLog) zs_cwlog = (unsigned) v;
      if (*s == ',') { s++; continue; }
      if (*s) goto bad;
      return 0;
    }
bad:
  zs_bad_option (arg, display);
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
static void zs_compress_update (ZSTD_CCtx *, int, const char *, long long);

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
  double elapsed = (bos_now_seconds () - start) * 1e9;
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
  struct zs_adaptation adapt = { .next = bos_now_seconds () + 1. / 6 };
  int last_chunk = 0, idle = 0;
  struct zs_decoder decoder = { .xz = LZMA_STREAM_INIT };
  struct zs_sparse holes = { .enabled = decompress && sparse > 0 };
  size_t capacity = decompress ? ZSTD_DStreamInSize () : ZS_CHUNK;
  int rc = -1, eof = 0;
  unsigned long long consumed = 0, produced = 0, frame_out = 0;
  unsigned long long frame_in = 0;
  double started = zs_trace ? bos_now_seconds () : 0;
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
          r = zs.CCtx_refPrefix (cs, zs_dict, zs_dict_size);
        }
      else if (!zs.isError (r) && zs_dict)
        r = zs.CCtx_loadDictionary (cs, zs_dict, zs_dict_size);
    }
  if (zs.isError (r)) goto liberr;
  if (!decompress && zs_display >= 4)
    {
      unsigned log = zs_cwlog ? zs_cwlog : zs_adapt ? 23 : ZSTD_getCParams (level, pledged, zs_dict_size).windowLog;
      unsigned long long window = 1ULL << (log & 31);
      if (pledged >= 0 && window > (unsigned long long) pledged) window = pledged;
      fprintf (stderr, "Decompression will require %llu B of memory\n", window ? window : 1);
    }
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
          do n = read (input, in + pending, capacity - pending); while (n < 0 && errno == EINTR && !bos_stopped ());
          if (n < 0) { rc = -1; ZS_ERR ("%s: %s \n", src, strerror (errno)); goto done; }
          if (!n) { eof = 1; break; }
          consumed += (size_t) n;
          pending += (size_t) n;
          if (!decompress && consumed == (unsigned long long) pledged) break;
        }
      if (!pending || (eof && decoder.format == ZS_ZSTD && pending == retained)) break;
      last_chunk = !decompress && src != zs_stdin_arg && pledged >= 0 && consumed == (unsigned long long) pledged;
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
                  started = bos_now_seconds ();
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
              r = decompress ? zs.decompressStream (ds, &ob, &ib)
                             : zs.compressStream2 (cs, &ob, &ib, last_chunk ? ZSTD_e_end : ZSTD_e_continue);
              if (!decompress && !zs.isError (r) && zs_adapt && zs.progression && !last_chunk)
                {
                  size_t changed = zs_adapt_level (cs, &adapt, &level, before == ib.pos);
                  if (zs.isError (changed)) r = changed;
                }
              if (zs.isError (r)) goto liberr;
            }
          else
            {
              int more = zs_decode_other (&decoder, &ib, &ob, src);
              if (more < 0) { rc = -1; goto done; }
              r = (size_t) more;
            }
          if (zs_progress && !decompress) zs_compress_update (cs, level, src, pledged);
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
          if (decompress && ib.pos == before && ob.pos == 0)
            {
              if (ib.pos == ib.size) break; /* Decoder needs more input. */
              rc = -1; builtin_error ("%s: codec made no progress", src); goto done;
            }
        }
      if (last_chunk) break;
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
  else if (!last_chunk || r)
    do
      {
        zs_outbuf ob = { out, ZS_CHUNK, 0 };
        r = zs.endStream (cs, &ob);
        if (zs.isError (r)) goto liberr;
        if (zs_progress) zs_compress_update (cs, level, src, pledged);
        if ((rc = zs_write_all (output, out, ob.pos, target)) < 0) goto done;
        produced += ob.pos;
        if (bos_stopped ()) { rc = -1; goto done; }
        /* Workers may have nothing ready yet; a codec that never has is broken. */
        idle = ob.pos ? 0 : idle + 1;
        if (r && idle > 10000) { rc = -1; builtin_error ("%s: encoder made no progress", src); goto done; }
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
  int level, decompress, to_stdout, force, remove, no_content_size, check;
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

/* Report the current native frame offset or the bytes emitted by the
   current LZ4 frame. At -vv the CLI shows each decoder step. */
static void
zs_update (const char *src, enum zs_format format, unsigned long long bytes)
{
  double now = bos_now_seconds (), amount;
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

static void
zs_compress_update (ZSTD_CCtx *cs, int level, const char *src, long long size)
{
  double now = bos_now_seconds ();
  if (!zs.progression || (zs_display < 4 && now < zs_next_update)) return;
  zs_next_update = now + 1. / 6;
  ZSTD_frameProgression p = zs.progression (cs);
  double ratio = (double) p.produced / (p.consumed + !p.consumed) * 100.;
  int pc, pb, po;
  double c, b, o;
  const char *uc, *ub, *uo;
  zs_human (p.consumed, &pc, &c, &uc);
  zs_clear_progress ();
  if (zs_display >= 3)
    {
      zs_human (p.ingested - p.consumed, &pb, &b, &ub);
      zs_human (p.produced, &po, &o, &uo);
      fprintf (stderr, "(L%d) Buffered:%5.*f%s - Consumed:%5.*f%s - Compressed:%5.*f%s => %.2f%% ",
               level, pb, b, ub, pc, c, uc, po, o, uo, ratio);
      return;
    }
  if (zs_nfiles > 1)
    {
      size_t n = strlen (src);
      fprintf (stderr, "Compress: %d/%d files. Current: ", zs_current, zs_nfiles);
      if (n > 18) fprintf (stderr, "...%s ", src + n - 15);
      else fprintf (stderr, "%*s ", (int) (18 - n), src);
    }
  fprintf (stderr, "Read:%6.*f%4s ", pc, c, uc);
  if (size >= 0 && src != zs_stdin_arg)
    {
      zs_human (size, &pb, &b, &ub);
      fprintf (stderr, "/%6.*f%4s", pb, b, ub);
    }
  fprintf (stderr, " ==> %2.f%%", ratio);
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
  while ((n = read (0, &c, 1)) < 0 && errno == EINTR && !bos_stopped ()) continue;
  int yes = n == 1 && (c == 'y' || c == 'Y');
  if (!yes) fprintf (stderr, "%s \n", abort_message);
  for (rest = c; n > 0 && rest != '\n';)
    while ((n = read (0, &rest, 1)) < 0 && errno == EINTR && !bos_stopped ()) continue;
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
          while ((out->fd = open (out->name, O_WRONLY)) < 0 && errno == EINTR && !bos_stopped ()) continue;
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
      while ((fd = open (src, O_RDONLY)) < 0 && errno == EINTR && !bos_stopped ()) continue;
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

/* A failed write must leave any existing dictionary intact. */
static int
zs_save_dict (const char *name, const unsigned char *data, size_t size)
{
  struct zs_out out = { .fd = -1 };
  struct zs_opts options = { .force = 1 };
  struct stat st;
  for (int i = 0; i < zs_nnames; i++)
    if (!stat (zs_names[i], &st) && zs_same_file (&st, name)) return 1;
  if (snprintf (out.name, sizeof out.name, "%s", name) >= (int) sizeof out.name || zs_out_open (&out, &options))
    { if (zs_display >= 1) fprintf (stderr, "Error 3 : cannot open %s \n", name); return 3; }
  int rc = zs_write_all (out.fd, data, size, name) ? 4 : 0;
  if (!rc && zs_out_commit (&out, NULL)) rc = 5;
  if (rc) zs_out_drop (&out);
  return rc;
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
        ".lz4", ".tlz4", ".lzma",
        ".7z", ".aa3", ".aac", ".aar", ".ace", ".alac", ".ape", ".apk", ".apng",
        ".arc", ".archive", ".arj", ".ark", ".asf", ".avi", ".avif", ".ba", ".br",
        ".bz2", ".cab", ".cdx", ".chm", ".cr2", ".divx", ".dmg", ".dng", ".docm",
        ".docx", ".dotm", ".dotx", ".dsft", ".ear", ".eftx", ".emz", ".eot", ".epub",
        ".f4v", ".flac", ".flv", ".gho", ".gif", ".gifv", ".gnp", ".iso", ".jar",
        ".jpeg", ".jpg", ".jxl", ".lz", ".lzh", ".m4a", ".m4v", ".mkv", ".mov",
        ".mp2", ".mp3", ".mp4", ".mpa", ".mpc", ".mpe", ".mpeg", ".mpg", ".mpl",
        ".mpv", ".msi", ".odp", ".ods", ".odt", ".ogg", ".ogv", ".otp", ".ots",
        ".ott", ".pea", ".png", ".pptx", ".qt", ".rar", ".s7z", ".sfx", ".sit",
        ".sitx", ".sqx", ".svgz", ".swf", ".tbz2", ".tib", ".tlz", ".vob", ".war",
        ".webm", ".webp", ".wma", ".wmv", ".woff", ".woff2", ".wvl", ".xlsx", ".xpi",
        ".xps", ".zip", ".zipx", ".zoo", ".zpaq",
        NULL };
      for (int i = 0; ext && ext != src && suffixes[i]; i++)
        if (!strcmp (ext, suffixes[i]))
          {
            if (zs_display >= 4) fprintf (stderr, "File is already compressed : %s \n", src);
            return 0;
          }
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
  if (!o->decompress && !o->test && !from_stdin && zs_dict && st.st_dev == zs_dict_stat.st_dev
      && st.st_ino == zs_dict_stat.st_ino)
    { ZS_ERR ("cannot use %s as an input file and dictionary \n", src); goto out; }
  if (!to_stdout && (zs_same_file (&st, target) || zs_out_open (&out, o) < 0)) goto out;
  if (!o->to_stdout || zs_nfiles == 1) zs_describe_output (o, to_stdout, out.regular);
  /* Once automatic sparse writes are turned off for a non-file or
     a new path, they stay off for the remaining inputs in this run. */
  if (!o->sparse && !out.regular) o->sparse = -1;
  /* -t decodes and discards (x3-034). */
  if (o->test && (sink = open ("/dev/null", O_WRONLY)) < 0)
    { builtin_error ("/dev/null: %s", strerror (errno)); goto out; }
  /* -11: zstd's error 11, which ends the run (r99-a6-007). */
  double start = bos_now_seconds ();
  clock_t cpu = clock ();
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
  if (!o->decompress && !o->test && zs_display >= 4)
    {
      double elapsed = bos_now_seconds () - start;
      if (elapsed > 0)
        fprintf (stderr, "%-20s : Completed in %.2f sec  (cpu load : %.0f%%)\n", src, elapsed,
                 (clock () - cpu) * 100. / CLOCKS_PER_SEC / elapsed);
    }
  rc = 0;
out:
  if (sink >= 0) close (sink);
  if (!from_stdin && in_fd >= 0) close (in_fd);
  zs_out_drop (&out);
  return rc;
}

/* The error of an output that several files share: its number is the status. */
static int
zs_close_failed (const struct zs_opts *o, const char *name)
{
  if (o->decompress)
    ZS_ERR ("error 72 : Write error : %s : cannot properly close output file \n", strerror (zs_lost));
  else
    ZS_ERR ("error 29 : Write error (%s) : cannot properly close %s \n", strerror (zs_lost), name);
  return o->decompress ? 72 : 29;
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
  if (zs_lost && status <= 1) { zs_out_drop (&out); return zs_close_failed (o, out.name); }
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
  printf ("%6u  %5u  %6.*f%4s  ", i->frames + i->skips, i->skips, pc, vc, uc);
  if (i->dknown)
    {
      zs_human (i->dsize, &pd, &vd, &ud);
      printf ("%8.*f%4s  %5.3f  ", pd, vd, ud, i->csize ? (double) i->dsize / (double) i->csize : 0.0);
    }
  else
    printf ("                     ");
  printf ("%5s  ", i->check ? "XXH64" : name ? "None" : "");
  if (!name) printf ("%d files\n", files); else printf ("%s\n", name);
}

/* Only headers, block lengths and checksums are needed. Never allocate from
   a frame's claimed size or read the payload just to list the file. */
static ssize_t
zs_peek (int fd, unsigned char *buf, size_t size, off_t offset)
{
  ssize_t n;
  do n = pread (fd, buf, size, offset); while (n < 0 && errno == EINTR && !bos_stopped ());
  return n;
}

/* A malformed block still leaves useful frame statistics (return 1).
   Return -1 if there should be no row at all. */
static int
zs_list_one (const char *name, struct zs_info *i)
{
  unsigned char b[ZSTD_FRAMEHEADERSIZE_MAX];
  struct stat st;
  int fd, rc = -1;
  off_t off = 0;
  const char *problem = NULL;
  memset (i, 0, sizeof *i);
  i->dknown = 1;
  if (stat (name, &st) < 0 || !S_ISREG (st.st_mode))
    { if (zs_display >= 1) fprintf (stderr, "Error : %s is not a file \n", name); return -1; }
  fd = open (name, O_RDONLY);
  if (fd < 0)
    {
      ZS_ERR ("%s: %s \n", name, strerror (errno));
      if (zs_display >= 1) fprintf (stderr, "Error: could not open source file %s \n", name);
      return -1;
    }
  i->csize = st.st_size;
  while (!off || off < st.st_size)
    {
      ssize_t n = zs_peek (fd, b, sizeof b, off);
      if (n < 0) { ZS_ERR ("%s: %s \n", name, strerror (errno)); goto done; }
      if (n < 6 || !zs_frame_magic (b) || (b[0] != 0x28 && n < 8))
        {
          if ((n < 6 || zs_frame_magic (b)) && zs_display >= 1)
            fprintf (stderr, "Error: reached end of file with incomplete frame \n");
          printf ("File \"%s\" not compressed by zstd \n", name);
          goto done;
        }
      if (b[0] != 0x28)
        {
          off += 8LL + bos_le32 (b + 4);
          i->skips++;
          continue;
        }
      ZSTD_frameHeader h;       /* 1.5.7 renamed it and keeps this name */
      if (ZSTD_getFrameHeader (&h, b, (size_t) n))
        { i->dknown = 0; problem = "Error: could not decode frame header"; break; }
      if (h.frameContentSize == ZSTD_CONTENTSIZE_UNKNOWN) i->dknown = 0;
      else i->dsize += h.frameContentSize;
      if (i->dict_id && h.dictID != i->dict_id)
        {
          fputs ("WARNING: File contains multiple frames with different dictionary IDs. Showing dictID 0 instead", stderr);
          i->dict_id = 0;
        }
      else i->dict_id = h.dictID;
      i->window = h.windowSize;
      off += h.headerSize;
      unsigned block;
      do
        {
          if (bos_stopped ()) goto done;
          if (zs_peek (fd, b, 3, off) != 3)
            { problem = "Error while reading block header"; goto done; }
          block = b[0] | (unsigned) b[1] << 8 | (unsigned) b[2] << 16;
          unsigned type = (block >> 1) & 3;
          if (type == 3) { problem = "Error: unsupported block type"; goto done; }
          off += 3 + (type == 1 ? 1 : block >> 3);
        }
      while (!(block & 1));
      if (h.checksumFlag)
        {
          i->check = 1;
          if (zs_peek (fd, b, 4, off) != 4)
            { problem = "Error: could not read checksum"; break; }
          i->sum = bos_le32 (b);
          off += 4;
        }
      i->frames++;
    }
  if (!problem && off > st.st_size)
    {
      if (zs_display >= 1)
        fprintf (stderr, "Error: seeked to position %llu, which is beyond file size of %llu\n \n",
                 (unsigned long long) off, i->csize);
      printf ("File \"%s\" is truncated \n", name);
    }
  else rc = 0;
done:
  close (fd);
  if (!problem) return rc;
  if (zs_display >= 1) fprintf (stderr, "%s \nError while parsing \"%s\" \n", problem, name);
  return 1;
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
  if (zs_stdin_input && (zs_nnames || !isatty (0))) ZS_ERR ("--list does not support reading from standard input \n");
  if (!zs_nnames || zs_stdin_input)
    {
      if (!zs_nnames && zs_display >= 1) fprintf (stderr, "No files given \n");
      return EXECUTION_FAILURE;
    }
  if (verbose)
    {
      for (int f = 0; f < zs_nnames; f++)
        {
          int rc = zs_list_one (zs_names[f], &i);
          if (rc) status = EXECUTION_FAILURE;
          if (rc < 0) { putchar ('\n'); continue; }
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
          if (i.check && i.frames == 1) printf ("Check: XXH64 %08x\n\n", i.sum);
          else printf ("Check: %s\n\n", i.check ? "XXH64" : "None");
        }
      return status;
    }
  printf ("Frames  Skips  Compressed  Uncompressed  Ratio  Check  Filename\n");
  for (int f = 0; f < zs_nnames; f++)
    {
      int rc = zs_list_one (zs_names[f], &i);
      if (rc) status = EXECUTION_FAILURE;
      if (rc < 0) continue;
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
  size_t bytes = strlen (name) + 1;
  if (zs_nnames >= (1 << 20) || bytes > (64u << 20) - zs_name_bytes)
    { ZS_ERR ("file list too large\n"); return -1; }
  if (zs_nnames == zs_names_size)
    {
      int size = zs_names_size ? zs_names_size * 2 : 64;
      char **names = realloc (zs_names, (size_t) size * sizeof *names);
      if (!names) { builtin_error ("%s", strerror (ENOMEM)); return -1; }
      zs_names = names; zs_names_size = size;
    }
  if (name == zs_stdin_arg) zs_names[zs_nnames] = zs_stdin_arg;
  else if (!(zs_names[zs_nnames] = strdup (name))) { builtin_error ("%s", strerror (ENOMEM)); return -1; }
  zs_name_bytes += bytes;
  zs_nnames++;
  return 0;
}

static void
zs_free_names (void)
{
  zs_name_bytes = 0;
  while (zs_nnames > 0)
    if (zs_names[--zs_nnames] != zs_stdin_arg) free (zs_names[zs_nnames]);
}

/* -r: add the regular files below DIR. Symbolic links are skipped with
   zstd's warning unless -f follows them. */
static int
zs_walk (const char *dir, const struct zs_opts *o, unsigned depth)
{
  if (depth > 128) { ZS_ERR ("directory nesting too deep\n"); return -1; }
  DIR *d = opendir (dir); struct dirent *e; int rc = 0;
  if (!d)
    {
      if (zs_display >= 1) fprintf (stderr, "Cannot open directory '%s': %s\n", dir, strerror (errno));
      return -1;
    }
  while (rc == 0 && (e = readdir (d)) != NULL)
    {
      char path[PATH_MAX]; struct stat st;
      if (bos_stopped ()) { rc = -1; break; }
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
      if (S_ISDIR (st.st_mode)) rc = zs_walk (path, o, depth + 1);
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
  struct stat st;
  char *list;
  int rc = 0;
  if (stat (file, &st) || !S_ISREG (st.st_mode) || st.st_size <= 0 || st.st_size > (50 << 20))
    goto bad;
  list = bos_read_file (file, 50u << 20, NULL);
  if (!list || !*list) { free (list); goto bad; }
  for (char *line = list; *line && !rc;)
    {
      char *end = strchr (line, '\n');
      if (end) *end++ = 0;
      if (o->recursive && !stat (line, &st) && S_ISDIR (st.st_mode))
        rc = zs_walk (line, o, 0);
      else rc = zs_add_name (line);
      if (!end) break;
      line = end;
    }
  free (list);
  return rc;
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

static int
zs_size (const char *p, unsigned long long *out)
{
  unsigned long long v = 0;
  for (; *p >= '0' && *p <= '9'; p++)
    {
      unsigned digit = *p - '0';
      if (v > (LLONG_MAX - digit) / 10ULL) goto big;
      v = v * 10 + digit;
    }
  if (*p == 'K' || *p == 'M')
    {
      unsigned shift = *p++ == 'K' ? 10 : 20;
      if (v > (unsigned long long) LLONG_MAX >> shift) goto big;
      v <<= shift;
      if (*p == 'i') p++;
      if (*p == 'B') p++;
    }
  if (*p)
    {
      fprintf (stderr, "error: only numeric values with optional suffixes K, KB, KiB, M, MB, MiB are allowed \n");
      return 1;
    }
  *out = v;
  return 0;
big:
  fprintf (stderr, "error: numeric value overflows size_t \n");
  return 1;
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

static void
zs_usage (FILE *f)
{
  fprintf (f,
           "Compress or decompress the INPUT file(s); reads from STDIN if INPUT is `-` or not provided.\n\n"
           "Usage: %s [OPTIONS...] [INPUT... | -] [-o OUTPUT]\n\n"
           "Options:\n"
           "  -o OUTPUT                     Write output to a single file, OUTPUT.\n"
           "  -k, --keep                    Preserve INPUT file(s). [Default] \n"
           "  --rm                          Remove INPUT file(s) after successful (de)compression.\n"
           "\n"
           "  -#                            Desired compression level, where `#` is a number between 1 and 19;\n"
           "                                lower numbers provide faster compression, higher numbers yield\n"
           "                                better compression ratios. [Default: 3]\n\n"
           "  -d, --decompress              Perform decompression.\n"
           "  -D DICT                       Use DICT as the dictionary for compression or decompression.\n\n"
           "  -f, --force                   Disable input and output checks. Allows overwriting existing files,\n"
           "                                receiving input from the console, printing output to STDOUT, and\n"
           "                                operating on links, block devices, etc. Unrecognized formats will be\n"
           "                                passed-through through as-is.\n\n"
           "  -h                            Display short usage and exit.\n"
           "  -H, --help                    Display full help and exit.\n"
           "  -V, --version                 Display the program version and exit.\n"
           "\n", zs_name);
}

static int
zs_help (int full)
{
  if (full) printf ("*** Zstandard CLI (%zu-bit) v%s, by Yann Collet ***\n\n", sizeof (void *) * 8, ZSTD_VERSION_STRING);
  zs_usage (stdout);
  if (full)
    printf (
           "Advanced options:\n"
           "  -c, --stdout                  Write to STDOUT (even if it is a console) and keep the INPUT file(s).\n\n"
           "  -v, --verbose                 Enable verbose output; pass multiple times to increase verbosity.\n"
           "  -q, --quiet                   Suppress warnings; pass twice to suppress errors.\n"
           "  --trace LOG                   Log tracing information to LOG.\n"
           "\n"
           "  --[no-]progress               Forcibly show/hide the progress counter. NOTE: Any (de)compressed\n"
           "                                output to terminal will mix with progress counter text.\n\n"
           "  -r                            Operate recursively on directories.\n"
           "  --filelist LIST               Read a list of files to operate on from LIST.\n"
           "  --output-dir-flat DIR         Store processed files in DIR.\n"
           "  --output-dir-mirror DIR       Store processed files in DIR, respecting original directory structure.\n"
           "\n"
           "  --[no-]check                  Add XXH64 integrity checksums during compression. [Default: Add, Validate]\n"
           "                                If `-d` is present, ignore/validate checksums during decompression.\n"
           "\n"
           "  --                            Treat remaining arguments after `--` as files.\n"
           "\n"
           "Advanced compression options:\n"
           "  --ultra                       Enable levels beyond 19, up to 22; requires more memory.\n"
           "  --fast[=#]                    Use to very fast compression levels. [Default: 1]\n"
           "  --adapt                       Dynamically adapt compression level to I/O conditions.\n"
           "  --long[=#]                    Enable long distance matching with window log #. [Default: 27]\n"
           "  --patch-from=REF              Use REF as the reference point for Zstandard's diff engine. \n\n"
           "  -T#                           Spawn # compression threads. [Default: 1; pass 0 for core count.]\n"
           "  --single-thread               Share a single thread for I/O and compression (slightly different than `-T1`).\n"
           "  --auto-threads={physical|logical}\n"
           "                                Use physical/logical cores when using `-T0`. [Default: Physical]\n\n"
           "  -B#                           Set job size to #. [Default: 0 (automatic)]\n"
           "  --rsyncable                   Compress using a rsync-friendly method (`-B` sets block size). \n"
           "\n"
           "  --exclude-compressed          Only compress files that are not already compressed.\n\n"
           "  --stream-size=#               Specify size of streaming input from STDIN.\n"
           "  --size-hint=#                 Optimize compression parameters for streaming input of approximately size #.\n"
           "  --target-compressed-block-size=#\n"
           "                                Generate compressed blocks of approximately # size.\n\n"
           "  --no-dictID                   Don't write `dictID` into the header (dictionary compression only).\n"
           "  --[no-]compress-literals      Force (un)compressed literals.\n"
           "  --[no-]row-match-finder       Explicitly enable/disable the fast, row-based matchfinder for\n"
           "                                the 'greedy', 'lazy', and 'lazy2' strategies.\n"
           "\n"
           "  --format=zstd                 Compress files to the `.zst` format. [Default]\n"
           "  --format=gzip                 Compress files to the `.gz` format.\n"
           "  --format=xz                   Compress files to the `.xz` format.\n"
           "  --format=lzma                 Compress files to the `.lzma` format.\n"
           "  --format=lz4                 Compress files to the `.lz4` format.\n"
           "\n"
           "Advanced decompression options:\n"
           "  -l                            Print information about Zstandard-compressed files.\n"
           "  --test                        Test compressed file integrity.\n"
           "  -M#                           Set the memory usage limit to # megabytes.\n"
           "  --[no-]sparse                 Enable sparse mode. [Default: Enabled for files, disabled for STDOUT.]\n"
           "  --[no-]pass-through           Pass through uncompressed files as-is. [Default: %s]\n"
           "\n"
           "Dictionary builder:\n"
           "  --train                       Create a dictionary from a training set of files.\n\n"
           "  --train-cover[=k=#,d=#,steps=#,split=#,shrink[=#]]\n"
           "                                Use the cover algorithm (with optional arguments).\n"
           "  --train-fastcover[=k=#,d=#,f=#,steps=#,split=#,accel=#,shrink[=#]]\n"
           "                                Use the fast cover algorithm (with optional arguments).\n\n"
           "  --train-legacy[=s=#]          Use the legacy algorithm with selectivity #. [Default: 9]\n"
           "  -o NAME                       Use NAME as dictionary name. [Default: dictionary]\n"
           "  --maxdict=#                   Limit dictionary to specified size #. [Default: 112640]\n"
           "  --dictID=#                    Force dictionary ID to #. [Default: Random]\n"
           "\n"
           "Benchmark options:\n"
           "  -b#                           Perform benchmarking with compression level #. [Default: 3]\n"
           "  -e#                           Test all compression levels up to #; starting level is `-b#`. [Default: 1]\n"
           "  -i#                           Set the minimum evaluation to time # seconds. [Default: 3]\n"
           "  -B#                           Cut file into independent chunks of size #. [Default: No chunking]\n"
           "  -S                            Output one benchmark result per input file. [Default: Consolidated result]\n"
           "  -D dictionary                 Benchmark using dictionary \n",
           !strcmp (zs_name, "zstdcat") ? "Enabled" : "Disabled");
  return fflush (stdout) ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

static int
zs_bad_option (const char *option, int display)
{
  if (display >= 1) fprintf (stderr, "Incorrect parameter: %s \n", option);
  if (display >= 2) zs_usage (stderr);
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
  if (display >= 4)
    printf ("zlib version %s\nlz4 version %s\nlzma version %s\n"
            "_POSIX_C_SOURCE defined: %ldL\n_POSIX_VERSION defined: %ldL \nPLATFORM_POSIX_VERSION defined: %ldL\n",
            zlibVersion (), LZ4_versionString (), lzma_version_string (),
            (long) _POSIX_C_SOURCE, (long) _POSIX_VERSION, (long) _POSIX_VERSION);
  return EXECUTION_SUCCESS;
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
  qsort (base, n, sizeof *base, bos_by_string);
  for (int i = 1; i < n; i++)
    if (!strcmp (base[i - 1], base[i]))
      fprintf (stderr, "WARNING: Two files have same filename: %s\n", base[i]);
  free (base);
}

/* Reuse contexts and verify the data outside the timed sections. For -bd,
   never size a buffer from an unchecked frame field. */
static int
zs_bench_group (const struct bench_input *b, int first, int last, unsigned seconds,
                size_t block, int decode, const void *dict, size_t dict_size)
{
  size_t chunk = block && block < b->largest ? block : b->largest;
  size_t plain = b->size, capacity = ZSTD_compressBound (chunk);
  int status = 0;
  if (!plain) { if (zs_display >= 1) fputs ("not enough memory for srcBuffer", stderr); return 20; }
  if (zs_display == 1)
    printf ("bench %s : input %zu bytes, %u seconds, %zu KB blocks\n", ZSTD_VERSION_STRING, plain, seconds, block >> 10);
  if (decode)
    {
      unsigned long long n = ZSTD_findDecompressedSize (b->data, b->size);
      if (n > BENCH_LIMIT)
        {
          if (zs_display >= 1)
            fprintf (stderr, "Error 32 : %s \n", n == ZSTD_CONTENTSIZE_ERROR
                     ? "Error while trying to assess decompressed size: data may be invalid"
                     : n == ZSTD_CONTENTSIZE_UNKNOWN ? "Decompressed size cannot be determined: cannot benchmark"
                     : "Decompressed size exceeds benchmark limit");
          return 1;
        }
      first = last = 0;
      plain = n;
      chunk = plain ? plain : 1;
    }
  void *encoded = decode ? NULL : malloc (capacity);
  void *decoded = malloc (chunk);
  ZSTD_CCtx *cs = decode ? NULL : ZSTD_createCCtx ();
  ZSTD_DCtx *ds = ZSTD_createDCtx ();
  if (!decoded || !ds || (!decode && (!encoded || !cs)))
    { builtin_error ("%s: cannot allocate benchmark buffers", b->name); status = 1; }
  for (int level = first; level <= last && !status; level++)
    {
      double enc = 0, dec = 0;
      unsigned long runs = 0;
      size_t bytes;
      if (zs_display >= 2) printf ("\r%70s\r |-%-17.17s : %9zu -> \r", "", b->name, plain);
      do
        {
          bytes = 0;
          if (decode)
            {
              double start = bos_now_seconds ();
              size_t n = ZSTD_decompress_usingDict (ds, decoded, chunk, b->data, b->size, dict, dict_size);
              dec += bos_now_seconds () - start;
              bytes = b->size;
              if (n != plain || bos_stopped ()) status = 1;
            }
          else
            {
              size_t pos = 0;
              for (int i = 0; i < b->count && !status; i++)
                while (pos < b->ends[i])
                  {
                    size_t n = b->ends[i] - pos < chunk ? b->ends[i] - pos : chunk;
                    double start = bos_now_seconds ();
                    size_t c = ZSTD_compress_usingDict (cs, encoded, capacity, b->data + pos, n, dict, dict_size, level);
                    double mid = bos_now_seconds ();
                    if (ZSTD_isError (c) || ZSTD_decompress_usingDict (ds, decoded, n, encoded, c, dict, dict_size) != n)
                      { status = 1; break; }
                    dec += bos_now_seconds () - mid;
                    enc += mid - start;
                    if (memcmp (decoded, b->data + pos, n) || bos_stopped ()) { status = 1; break; }
                    bytes += c;
                    pos += n;
                  }
            }
          runs++;
        }
      while (!status && enc + dec < seconds);
      if (status) { ZS_ERR ("%s: benchmark failed\n", b->name); break; }
      double ratio = bytes ? (double) plain / bytes : 0;
      double c = enc ? plain / 1e6 * runs / enc : 0, d = dec ? plain / 1e6 * runs / dec : 0;
      if (zs_display == 1)
        printf ("-%-2d%12zu (%.3f) %6.2f MB/s %6.1f MB/s  %s\n", level, bytes, ratio, c, d, b->name);
      else if (zs_display >= 2)
        {
          if (!decode)
            printf (" |-%-17.17s : %9zu -> %9zu (x%.*f), %6.*f MB/s \r",
                    b->name, plain, bytes, ratio < 10 ? 3 : 2, ratio, c < 100 ? 2 : 1, c);
          printf (" |-%-17.17s : %9zu -> %9zu (x%.*f), %6.*f MB/s, %6.1f MB/s\r%2d#\n",
                  b->name, plain, bytes, ratio < 10 ? 3 : 2, ratio, c < 100 ? 2 : 1, c, d, level);
        }
    }
  ZSTD_freeCCtx (cs); ZSTD_freeDCtx (ds);
  free (encoded); free (decoded);
  return status;
}

static int
zs_benchmark (int first, int last, unsigned seconds, unsigned block, const char *dict,
              int decode, int separate, unsigned percent)
{
  int status = 0;
  char *reference = NULL;
  size_t dict_size = 0;
  if (dict && !(reference = bos_read_file (dict, 32u << 20, &dict_size)))
    {
      if (zs_display >= 1) fprintf (stderr, "error loading %s : %s \nbenchmark aborted", dict, strerror (errno));
      return 17;
    }
  int count = separate && zs_nnames ? 1 : zs_nnames;
  for (int i = 0; i < (separate && zs_nnames ? zs_nnames : 1) && !status; i++)
    {
      struct bench_input b = { 0 };
      const char *failed;
      if (bench_load (&b, count ? (const char *const *) (zs_names + i) : NULL, count, percent, zs_display >= 2, &failed))
        { if (zs_display >= 1) fputs ("Error loading files", stderr); status = 15; }
      else status = zs_bench_group (&b, first, last, seconds, block, decode, reference, dict_size);
      bench_release (&b);
    }
  free (reference);
  return status;
}

/* The work, shared with zstdcat. */
static int
zs_run (WORD_LIST *list, int cat_mode)
{
  struct zs_opts o = { .format = &zs_formats[0], .level = ZS_DEFAULT_LEVEL, .decompress = cat_mode, .to_stdout = cat_mode,
                       .force = cat_mode, .check = 1, .stream_size = -1, .pass_through = cat_mode ? 1 : -1 };
  WORD_LIST *l; int status = EXECUTION_SUCCESS, nfiles = 0, list_mode = 0, ultra = 0, train = 0, show_cparams = 0;
  /* zstd's default display level. -q lowers it, -v raises it; -V reads it
     and returns (r86-a3-001). */
  int display = cat_mode ? 1 : 2, benchmark = 0, progress = 0;
  unsigned threads = 1;
  int single_thread = 0, thread_option = 0, logical = 0, force_console = 0;
  int rsync = 0, dict_level = 3;
  const char *patch = NULL;
  unsigned block = 0, dict_id = 0;
  struct zs_training training = { .params = { .d = 8, .f = 20, .steps = 4, .splitPoint = .75,
    .accel = 1, .shrinkDictMaxRegression = 1 }, .selectivity = 9 };
  zs_adapt = 0; zs_min_level = ZSTD_minCLevel (); zs_max_level = ZSTD_maxCLevel ();
  zs_name = cat_mode ? "zstdcat" : this_command_name && (!strcmp (this_command_name, "unzstd")
            || !strcmp (this_command_name, "zstdmt")) ? this_command_name : "zstd";
  if (!strcmp (zs_name, "zstdmt")) { thread_option = 1; threads = 0; }
  unsigned bench_end = 0, bench_seconds = 3, percent = 50;
  int separate = 0;
  const char *dict_file = NULL; unsigned maxdict = 112640; unsigned long_log = 0;
  zs_dict = NULL; zs_dict_size = 0; zs_prefix = 0; zs_memlimit = 0;
  zs_ldm = 0; zs_ldm_log = 0; zs_ncpar = 0; zs_cwlog = 0; zs_no_dictid = 0;
  zs_display = 2; zs_pause = 0;
  zs_tot_in = zs_tot_out = 0; zs_tot_files = 0; zs_nfiles = 0;
  /* ZSTD_CLEVEL: the default level, below the command line's. */
  const char *env_level = getenv ("ZSTD_CLEVEL");
  if (env_level)
    {
      const char *p = env_level + (*env_level == '-' || *env_level == '+');
      unsigned v;
      int err = *p >= '0' && *p <= '9' ? zs_count (p, &v, NULL) : 1;
      if (err || v > INT_MAX)
        fprintf (stderr, "Ignore environment variable setting ZSTD_CLEVEL=%s: %s \n", env_level,
                 err == 1 ? "not a valid integer value" : "numeric value too large");
      else o.level = *env_level == '-' ? -(int) v : (int) v;
    }

  /* unzstd is zstd -d. It does not force standard output; -c still does.
     A later --compress selects compression. */
  if (this_command_name && !strcmp (this_command_name, "unzstd"))
    o.decompress = 1;

  /* Options count wherever they are, up to "--". The operands go into a
     list of their own. */
  const char **words;
  int nwords = 1, nops = 0, nlists = 0, literal = INT_MAX;
  for (l = list; l; l = l->next) nwords++;
  words = malloc ((size_t) nwords * sizeof *words);
  if (!words) { builtin_error ("%s", strerror (ENOMEM)); return EXECUTION_FAILURE; }
  zs_words = words;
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
      if (strcmp (w, "--quiet") == 0) { display--; continue; }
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
      if (!strcmp (w, "--patch-from") || !strncmp (w, "--patch-from=", 13))
        {
          if (w[12]) patch = w + 13;
          else if (zs_following_arg (&l, &patch, display)) return EXECUTION_FAILURE;
          ultra = 1;
          continue;
        }
      if (!strcmp (w, "--auto-threads") || !strncmp (w, "--auto-threads=", 15))
        {
          const char *v;
          if (w[14]) v = w + 15;
          else if (zs_following_arg (&l, &v, display)) return EXECUTION_FAILURE;
          logical = !strcmp (v, "logical");
          continue;
        }
      if (!strncmp (w, "--", 2))
        {
          static const char *const numeric[] = { "--stream-size", "--size-hint", "--block-size",
            "--target-compressed-block-size", "--maxdict", "--dictID", "--memory", "--memlimit", "--threads" };
          size_t k = 0;
          for (; k < sizeof numeric / sizeof *numeric; k++)
            {
              size_t len = strlen (numeric[k]);
              /* The CLI matches a prefix, then takes the next word
                 unless the next character is '='. This also determines
                 the diagnostic for --memlimit-decompress. */
              if (strncmp (w, numeric[k], len)) continue;
              const char *arg;
              if (w[len] == '=') arg = w + len + 1;
              else if (zs_following_arg (&l, &arg, display)) return EXECUTION_FAILURE;
              unsigned v = 0;
              if (k < 4)
                {
                  unsigned long long size;
                  if (zs_size (arg, &size)) return EXECUTION_FAILURE;
                  if (k == 0) o.stream_size = size ? (long long) size : -1;
                  if (k == 1) zs_param (ZSTD_c_srcSizeHint, size > INT_MAX ? INT_MAX : (int) size);
                  if (k == 2) block = size > INT_MAX ? INT_MAX : (unsigned) size;
                  if (k == 3) zs_param (ZSTD_c_targetCBlockSize, size > INT_MAX ? INT_MAX : (int) size);
                }
              else if (zs_u32 (arg, &v)) return EXECUTION_FAILURE;
              else if (k == 4) maxdict = v;
              else if (k == 5) dict_id = v;
              else if (k == 6 || k == 7) zs_memlimit = v;
              else { threads = v; thread_option = 1; single_thread = 0; }
              break;
            }
          if (k < sizeof numeric / sizeof *numeric) continue;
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
      if (!strcmp (w, "--compress-literals") || !strcmp (w, "--no-compress-literals"))
        { zs_param (ZSTD_c_literalCompressionMode, w[2] == 'n' ? ZSTD_ps_disable : ZSTD_ps_enable); continue; }
      if (!strcmp (w, "--row-match-finder") || !strcmp (w, "--no-row-match-finder"))
        { zs_param (ZSTD_c_useRowMatchFinder, w[2] == 'n' ? ZSTD_ps_disable : ZSTD_ps_enable); continue; }
      if (!strcmp (w, "--priority=rt") || !strcmp (w, "--mmap-dict") || !strcmp (w, "--no-mmap-dict")
          || !strcmp (w, "--asyncio") || !strcmp (w, "--no-asyncio")) continue;
      if (!strcmp (w, "--single-thread"))
        { single_thread = thread_option = 1; threads = 0; continue; }
      if (!strcmp (w, "--rsyncable")) { rsync = 1; continue; }
      if (!strcmp (w, "--adapt") || !strncmp (w, "--adapt=", 8))
        {
          zs_adapt = 1;
          if (!w[7]) continue;
          const char *s = w + 8;
          for (;;)
            {
              if (strncmp (s, "min=", 4) && strncmp (s, "max=", 4)) return zs_bad_option (w, display);
              int *bound = s[1] == 'i' ? &zs_min_level : &zs_max_level;
              s += 4;
              int sign = *s == '-' ? -1 : 1;
              if (sign < 0) s++;
              unsigned v;
              if (zs_count (s, &v, &s) || v > INT_MAX) return zs_bad_option (w, display);
              *bound = sign * (int) v;
              if (!*s) break;
              if (*s++ != ',') return zs_bad_option (w, display);
            }
          if (zs_min_level > zs_max_level || zs_min_level < ZSTD_minCLevel () || zs_max_level > ZSTD_maxCLevel ())
            return zs_bad_option (w, display);
          continue;
        }
      if (strcmp (w, "--ultra") == 0) { ultra = 1; continue; }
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
          int e = zs_parse_cparams (w, display);
          if (e) return e == -11 ? 11 : EXECUTION_FAILURE;
          continue;
        }
      if (strcmp (w, "--verbose") == 0) { display++; continue; }
      if (strcmp (w, "--help") == 0) return zs_help (1);
      /* -V/--version with other options, then exit (r86-a3-001).
         --version=anything is not this option. */
      if (strcmp (w, "--version") == 0) return zs_show_version (display);
      if (!strcmp (w, "--train")) { if (!train) train = ZS_FASTCOVER; continue; }
      if (!strncmp (w, "--train-", 8))
        {
          const char *method = w + 8;
          if (!strncmp (method, "fastcover", 9)) { train = ZS_FASTCOVER; method += 9; }
          else if (!strncmp (method, "cover", 5)) { train = ZS_COVER; method += 5; }
          else if (!strncmp (method, "legacy", 6)) { train = ZS_LEGACY; method += 6; }
          else return zs_bad_option (w, display);
          if (zs_train_options (&training, train, method)) return zs_bad_option (w, display);
          continue;
        }
      if (strncmp (w, "--fast", 6) == 0 && (w[6] == 0 || w[6] == '='))
        {
          /* --fast[=N]: the negative levels (x3-039). */
          unsigned lv = 1;
          const char *end;
          if (w[6] && zs_count (w + 7, &lv, &end)) return zs_u32 (w + 7, &lv);
          if (!lv) return zs_bad_option (w, display);
          o.level = lv > (unsigned) -ZSTD_minCLevel () ? ZSTD_minCLevel () : -(int) lv;
          if (w[6]) dict_level = o.level;
          continue;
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
          case 'q': display--; break;
          case 'v': display++; break;
          case 'V':
            return zs_show_version (display);
          case 'h': case 'H': return zs_help (*p == 'H');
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
              if (level) dict_level = o.level;
              if (*p == 'B') block = value;
              if (*p == 's') training.selectivity = value;
              if (*p == 'b') benchmark = 1;
              if (*p == 'e') bench_end = value;
              if (*p == 'i') bench_seconds = value;
              if (*p == 'P') percent = value;
              if (*p == 'M') zs_memlimit = value;
              if (*p == 'T') { threads = value; thread_option = 1; single_thread = 0; }
              p = end - 1;
              break;
            }
          case 'n': break;
          case 'S': separate = 1; break;
          case 'D':
            if (p[1] == '=') { dict_file = p + 2; p += strlen (p) - 1; }
            else if (zs_following_arg (&l, &dict_file, display)) return EXECUTION_FAILURE;
            break;
          case 't': list_mode = 0; o.test = 1; break;
          case 'l': o.test = 0; list_mode = 1; break;
          case 'r': o.recursive = 1; break;
          case 'C': o.check = 1; break;
          case 'o':
            if (p[1] == '=') { o.outname = p + 2; p += strlen (p) - 1; }
            else if (zs_following_arg (&l, &o.outname, display)) return EXECUTION_FAILURE;
            o.to_stdout = 0; break;
          default: return zs_bad_option ((char[]) { '-', *p, 0 }, display);
          }
    }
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
          if (display >= 2)
            fprintf (stderr, "Warning : %s is a symbolic link, ignoring \n", w);
          continue;
        }
      operands++;
      if (is_stdin) zs_stdin_input = 1;
      if (o.recursive && !is_stdin && stat (w, &fs) == 0 && S_ISDIR (fs.st_mode)) r = zs_walk (w, &o, 0);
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
  if (!list_mode && !train && !benchmark && !o.test && zs_display == 2
      && (o.to_stdout || (o.outname && !strcmp (o.outname, "-"))
          || (!o.outname && (nfiles == 0 || (nfiles == 1 && zs_stdin_input)))))
    zs_display = 1;
  zs_progress = zs_display >= 1 && (progress > 0 ||
                (!progress && zs_display >= 2 && isatty (STDERR_FILENO)));
  zs_next_update = 0;
  if (display >= 3) zs_welcome ();
  if (threads > 1 && o.decompress && !o.test && !list_mode && display >= 2)
    fprintf (stderr, "Warning : decompression does not support multi-threading\n");
  if (!thread_option && (!o.decompress || o.test || list_mode))
    threads = zs_default_workers (display);
  if (thread_option && !threads && !single_thread)
    {
      threads = zs_cpus (logical);
      if (display >= 3) fprintf (stderr, "Note: %u %s core(s) detected \n", threads, logical ? "logical" : "physical");
    }
  if (display >= 4 && !benchmark) fprintf (stderr, "Compressing with %u worker threads \n", threads);
  zs_workers = threads > 64 ? 64 : threads;
  /* As zstd: above 19 without --ultra, or above 22 with it, is lowered
     to that maximum with a warning. */
  if (!benchmark && !list_mode && !train && o.level > (ultra ? 22 : 19))
    {
      int max = ultra ? 22 : 19;
      if (display >= 2) fprintf (stderr, "Warning : compression level higher than max, reduced to %d \n", max);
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
  if (patch && dict_file && !list_mode && !train)
    {
      if (display >= 1) fprintf (stderr, "error : can't use -D and --patch-from=# at the same time \n");
      return 1;
    }
  if (patch) { dict_file = patch; zs_prefix = 1; }
  zs_ldm_log = long_log;
  if (!zs_cwlog && zs_ldm) zs_cwlog = long_log;
  if (long_log > 31 && (o.decompress || o.test) && !list_mode && !train)
    {
      fprintf (stderr, "zstd: error 11 : Parameter is out of bound \n");
      return 11;
    }
  if (!train && !zs_memlimit && zs_cwlog) zs_memlimit = 1u << (zs_cwlog & 31);
  if (zs_memlimit && zs_memlimit < 1024 && (o.decompress || o.test) && !list_mode && !train)
    {
      /* Below libzstd's smallest window: zstd's own error and status. */
      fprintf (stderr, "zstd: error 11 : Parameter is out of bound \n");
      return 11;
    }
  if (benchmark)
    {
      if (o.format->format != ZS_ZSTD)
        { if (display >= 1) fputs ("benchmark mode is only compatible with zstd format \n", stderr); return 1; }
      unsigned max = 22;
      if (o.level > 22) o.level = 22;
      if (o.level < ZSTD_minCLevel ()) o.level = ZSTD_minCLevel ();
      if (bench_end > max) bench_end = max;
      int last = (int) bench_end > o.level && bench_end ? (int) bench_end : o.level;
      return zs_benchmark (o.level, last, bench_seconds, block, dict_file, o.decompress, separate, percent);
    }
  if (zs_load () < 0) return EXECUTION_FAILURE;
  if (train)
    {
      training.params.nbThreads = zs_workers > 4 ? 4 : zs_workers;
      training.params.zParams = (ZDICT_params_t) { .compressionLevel = dict_level, .dictID = dict_id,
        .notificationLevel = zs_display > 0 ? (unsigned) zs_display : 0 };
      return zs_train (o.outname ? o.outname : "dictionary", maxdict, block, train, &training);
    }
  if (list_mode) return zs_list (display > 2);
  if (show_cparams && o.decompress && !o.test)
    {
      fprintf (stderr, "error : can't use --show-default-cparams in decompression mode \n");
      return EXECUTION_FAILURE;
    }
  if (!o.decompress && !o.test)
    {
      if (!zs_workers && block && zs_display >= 2)
        fputs ("Setting block size is useless in single-thread mode \n", stderr);
      if (!zs_workers && (zs_adapt || rsync))
        {
          ZS_ERR ("error 1 : %s mode is not compatible with single thread mode \n \n", zs_adapt ? "Adaptive" : "Rsyncable");
          return 1;
        }
      if (zs_adapt && !zs_cwlog) zs_param (ZSTD_c_windowLog, 23);
      if (o.level < zs_min_level) o.level = zs_min_level;
      if (o.level > zs_max_level) o.level = zs_max_level;
      /* Some static libraries omit the worker pool. In those builds
         use the serial encoder, including for the default of one worker. */
      if (zs.handle || ZSTD_cParam_getBounds (ZSTD_c_nbWorkers).upperBound)
        {
          zs_param (ZSTD_c_nbWorkers, (int) zs_workers);
          if (rsync) zs_param (ZSTD_c_rsyncable, 1);
          if (block) zs_param (ZSTD_c_jobSize, (int) block);
        }
      else
        {
          if ((threads > 1 || rsync || zs_adapt) && zs_display >= 2)
            fputs ("zstd: worker support unavailable, using single-thread compression \n", stderr);
          zs_adapt = 0;
        }
      if (dict_file && !patch) zs_param (ZSTD_c_enableDedicatedDictSearch, 1);
    }
  if ((show_cparams || display >= 4) && !o.decompress && !o.test)
    {
      struct stat ds;
      size_t dict_size = dict_file && stat (dict_file, &ds) == 0 ? (size_t) ds.st_size : 0;
      for (int i = 0; i < (nfiles ? nfiles : 1); i++)
        {
          const char *name = nfiles ? zs_names[i] : zs_stdin_arg;
          if (show_cparams) zs_show_cparams (name, o.level, dict_size);
          if (display < 4) continue;
          unsigned long long len = name != zs_stdin_arg && !stat (name, &ds) ? (unsigned long long) ds.st_size : ZSTD_CONTENTSIZE_UNKNOWN;
          ZSTD_compressionParameters cp = ZSTD_getCParams (o.level, len, dict_size);
          for (int j = 0; j < zs_ncpar; j++)
            {
              int v = zs_cpar[j].v;
              if (!v) continue;
              switch (zs_cpar[j].p)
                {
                case ZSTD_c_hashLog: cp.hashLog = v; break;
                case ZSTD_c_chainLog: cp.chainLog = v; break;
                case ZSTD_c_searchLog: cp.searchLog = v; break;
                case ZSTD_c_minMatch: cp.minMatch = v; break;
                case ZSTD_c_targetLength: cp.targetLength = v; break;
                case ZSTD_c_strategy: cp.strategy = (ZSTD_strategy) v; break;
                default: break;
                }
            }
          fprintf (stderr, "--zstd=wlog=%u,clog=%u,hlog=%u,slog=%u,mml=%u,tlen=%u,strat=%u\n",
                   zs_cwlog ? zs_cwlog : cp.windowLog, cp.chainLog, cp.hashLog, cp.searchLog,
                   cp.minMatch, cp.targetLength, (unsigned) cp.strategy);
        }
      if (display >= 4)
        {
          fprintf (stderr, "--format=%s --no-sparse%s%s --block-size=%u", o.format->suffix,
                   zs_no_dictid ? " --no-dictID" : "", o.check ? "" : " --no-check", block);
          if (zs_adapt) fprintf (stderr, " --adapt=min=%d,max=%d", zs_min_level, zs_max_level);
          if (rsync) fputs (" --rsyncable", stderr);
          if (o.stream_size > 0) fprintf (stderr, " --stream-size=%lld", o.stream_size);
          fprintf (stderr, " --memory=%u --threads=%u%s --%scontent-size\n", ZS_MEMLIMIT (), threads,
                   o.exclude_compressed ? " --exclude-compressed" : "", o.no_content_size ? "no-" : "");
        }
    }
  if (!o.decompress && !o.test && (zs_ldm || zs_ncpar > 1))
    {
      /* Check explicit settings before creating any output. */
      ZSTD_CStream *cs = zs.createCStream ();
      if (!cs) { builtin_error ("%s", strerror (ENOMEM)); return EXECUTION_FAILURE; }
      size_t r = zs.initCStream (cs, o.level);
      if (!zs.isError (r)) r = zs_set_cparams (cs);
      zs.freeCStream (cs);
      if (zs.isError (r))
        {
          ZS_ERR ("error 11 : Parameter is out of bound \n");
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
      if (!S_ISREG (ds.st_mode)) { ZS_ERR ("error 32 : Dictionary %s must be a regular file. \n", dict_file); return 32; }
      zs_dict_stat = ds;
      if (!patch && ds.st_size > (32 << 20))
        { ZS_ERR ("error 34 : Dictionary file %s is too large (> 33554432 bytes) \n", dict_file); return 34; }
      if (patch && !o.decompress && !o.test)
        {
          struct stat st;
          long long size = o.stream_size;
          if (size < 0 && nfiles && !zs_stdin_input && !stat (zs_names[0], &st) && S_ISREG (st.st_mode)) size = st.st_size;
          if (size < 0) { ZS_ERR ("error 42 : Using --patch-from with stdin requires --stream-size \n"); return 42; }
          if (size > (1LL << 31)) { ZS_ERR ("error 42 : Can't handle files larger than 2 GB\n \n"); return 42; }
          unsigned log = 1;
          while (log < 31 && (1LL << log) <= size) log++;
          zs_param (ZSTD_c_windowLog, log < 10 ? 10 : (int) log);
          ZSTD_compressionParameters cp = ZSTD_getCParams (o.level, size, ds.st_size);
          if (!zs_ldm && log > cp.chainLog - (cp.strategy >= ZSTD_btlazy2))
            {
              if (zs_display >= 2) fputs ("long mode automatically triggered\n", stderr);
              zs_param (ZSTD_c_enableLongDistanceMatching, 1);
            }
        }
      if (!(zs_prefix ? zs.CCtx_refPrefix && zs.DCtx_refPrefix : zs.CCtx_loadDictionary && zs.DCtx_loadDictionary))
        { builtin_error ("%s: dictionaries are not in this zstd library", dict_file); return EXECUTION_FAILURE; }
      if (display >= 4) fprintf (stderr, "Loading %s as dictionary \n", dict_file);
      if (zs_slurp (dict_file, &zs_dict, &zs_dict_size) < 0) return EXECUTION_FAILURE;
    }
  zs_lost = 0;
  zs_shared = nfiles > 1 && !o.test && (o.to_stdout || o.outname);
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
      if (r >= -1 && zs_lost) status = zs_close_failed (&o, ZS_STDOUT);
      else if (r >= -1) zs_summary_total (o.decompress || o.test);
    }
  if (fflush (stdout) == EOF) status = EXECUTION_FAILURE;
  return status;
}

int
bashos_zstd_run (WORD_LIST *list, int cat_mode)
{
  int status = zs_run (list, cat_mode);
  zs_shared = zs_lost = 0;
  free (zs_dict); zs_dict = NULL; zs_dict_size = 0;
  zs_free_names ();
  free (zs_names); zs_names = NULL; zs_names_size = 0;
  free (zs_words); zs_words = NULL;
  if (zs.handle) dlclose (zs.handle);
  memset (&zs, 0, sizeof zs);
  if (fflush (stdout) == EOF) status = 1;
  if (zs_trace) { fclose (zs_trace); zs_trace = NULL; }
  if (zs_pause && status <= 1)
    {
      char c;
      fflush (stdout);
      fprintf (stderr, "Press enter to continue... \n");
      while (read (STDIN_FILENO, &c, 1) < 0 && errno == EINTR && !bos_stopped ()) continue;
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
  "  --train-cover, --train-fastcover, --train-legacy  select a trainer",
  "  --dictID=N   set the dictionary ID, -B# splits input into samples",
  "  --adapt[=min=N,max=N]   adjust level as compression jobs finish",
  "  --rsyncable  choose stable job boundaries for similar inputs",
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
