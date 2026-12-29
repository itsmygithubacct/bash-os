/* SPDX-License-Identifier: MIT */
/* zlib.c — multi-format compression/decompression loadable for bash.
 *
 * Wraps libz / liblzma / libzstd as a single bash builtin. Operates on
 * file descriptors (read(2)/write(2)) for NUL safety — same model as
 * binhex. Supports gzip (RFC 1952), zlib (RFC 1950), raw deflate
 * (RFC 1951), xz/lzma, and zstd in both directions.
 *
 * Why this exists:
 *   /docs/bash/COMPRESSION-LIMIT.txt explains why pure bash can't do
 *   gzip/xz/zstd at usable speed. This loadable is the bash-os answer:
 *   a static C wrapper around mature audited libraries (libz, liblzma,
 *   libzstd), exposed as a bash builtin so callers don't fork.
 *
 * Usage:
 *     zlib < foo.gz > foo                 # decode (default)
 *     zlib -e < foo > foo.gz              # encode (gzip default)
 *     zlib -e -1 < foo > foo.gz           # fastest level
 *     zlib -e -9 < foo > foo.gz           # max level
 *     zlib -f xz < foo.xz > foo
 *     zlib -f zstd < foo.zst > foo
 *     zlib -e -f zstd -3 < foo > foo.zst  # zstd level 3
 *     zlib -z < foo.zlib > foo            # raw RFC 1950 zlib
 *     zlib -R < foo.deflate > foo         # raw RFC 1951 deflate
 *
 * NUL safety: input/output flow through file descriptors (no bash
 * variable in the byte path). Output is binary; pipe to `binhex` if
 * you need to round-trip through a bash variable.
 *
 * --- LICENSE ---
 * MIT License
 *
 * Copyright (c) 2026 bash_linux contributors
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 * OR IMPLIED. See the full MIT text for the standard disclaimer.
 *
 * Note: when compiled and statically linked into GNU Bash, the resulting
 * combined binary is a derivative work of bash and is governed by GPL-3+
 * (bash's license). MIT for this source file is GPL-3+-compatible, so
 * the binary's GPL-3+ status is unchanged. The MIT grant lets anyone
 * lift this file into a non-GPL project independently of our build.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>

#include <zlib.h>
#include <lzma.h>
#include <zstd.h>
#include <bzlib.h>

#include "loadables.h"
#include "utility-signal.h"
#include "trap.h"

/* zlib can run with a shell trap pending while its read is interrupted. */
static int
bz_interrupted (void)
{
  return bos_stopped () || signal_is_pending (SIGINT);
}

#define BZ_BUFSZ 65536

enum bz_format { BZ_GZIP = 0, BZ_XZ, BZ_LZMA, BZ_ZSTD, BZ_ZLIB, BZ_DEFLATE, BZ_BZIP2 };

/* A codec's result when trailing garbage followed a complete gzip member
   or bzip2 stream (decoding itself succeeded). */
#define BZ_GARBAGE 2

/* ---- gzip / zlib / deflate (libz) ----------------------------------- */
static int
bz_codec_zlib (int in_fd, int out_fd, int encode, int level, enum bz_format fmt)
{
  z_stream s;
  unsigned char inbuf[BZ_BUFSZ], outbuf[BZ_BUFSZ];
  int ret, wbits;
  ssize_t n = 0;

  memset (&s, 0, sizeof s);

  /* wbits convention (zlib.h):
   *    8..15      → zlib wrap
   *    -8..-15    → raw deflate (no header/trailer)
   *    16+(8..15) → gzip wrap (encode side)
   *    32+(8..15) → autodetect (inflate side; gzip OR zlib)
   */
  switch (fmt)
    {
    case BZ_GZIP:    wbits = encode ? (15 + 16) : (15 + 32); break;
    case BZ_ZLIB:    wbits = 15;                              break;
    case BZ_DEFLATE: wbits = -15;                             break;
    default:         builtin_error ("bz_codec_zlib: bad format");  return 1;
    }

  if (encode)
    {
      if (level < 0) level = Z_DEFAULT_COMPRESSION;
      ret = deflateInit2 (&s, level, Z_DEFLATED, wbits, 8, Z_DEFAULT_STRATEGY);
    }
  else
    {
      ret = inflateInit2 (&s, wbits);
    }
  if (ret != Z_OK)
    {
      /* On init failure, s.msg may be NULL (stream wasn't fully set up).
         zError(ret) is a static lookup that always returns a string. */
      builtin_error ("zlib init: %s", zError (ret));
      return 1;
    }

  for (;;)
    {
      /* Read input unless leftover data from a concatenated gzip member
       * boundary is already buffered (inflateReset preserves avail_in). */
      if (s.avail_in == 0)
        {
          n = bos_read (in_fd, inbuf, sizeof inbuf);
          if (n < 0)
            {
              if (errno == EINTR && !bz_interrupted ()) continue;
              builtin_error ("read: %s", strerror (errno));
              (encode ? deflateEnd : inflateEnd) (&s);
              return 1;
            }
          s.next_in = inbuf;
          s.avail_in = (uInt) n;
        }
      int flush = (n == 0) ? Z_FINISH : Z_NO_FLUSH;

      do
        {
          s.next_out = outbuf;
          s.avail_out = sizeof outbuf;
          ret = encode ? deflate (&s, flush) : inflate (&s, flush);
          /* Inflate may produce valid prefix bytes in the same call that
             detects a CRC or length error. Keep streaming output visible
             before reporting the failure, as gzip does. */
          size_t produced = sizeof outbuf - s.avail_out;
          if (produced > 0)
            {
              unsigned char *p = outbuf;
              size_t left = produced;
              while (left > 0)
                {
                  ssize_t w = write (out_fd, p, left);
                  if (w <= 0)
                    {
                      if (w < 0 && errno == EINTR && !bz_interrupted ()) continue;
                      if (w == 0) errno = EIO;
                      builtin_error ("write: %s", strerror (errno));
                      (encode ? deflateEnd : inflateEnd) (&s);
                      return 1;
                    }
                  p += w;
                  left -= (size_t) w;
                }
            }
          /* A full output buffer may consume the last input byte.
             Refill before retrying so lack of input is not an error. */
          if (ret == Z_BUF_ERROR && !s.avail_in && n > 0)
            break;
          if (ret == Z_STREAM_ERROR ||
              ret == Z_NEED_DICT    ||
              ret == Z_DATA_ERROR   ||
              ret == Z_MEM_ERROR    ||
              ret == Z_BUF_ERROR)
            {
              builtin_error ("zlib: %s",
                             s.msg ? s.msg : zError (ret));
              (encode ? deflateEnd : inflateEnd) (&s);
              return 1;
            }
        }
      while (s.avail_out == 0 && ret != Z_STREAM_END && (s.avail_in || !n));

      if (ret == Z_STREAM_END)
        {
          /* Concatenated gzip: inflate does not auto-skip to the next
           * member, so we inflateReset and continue when more input is
           * available (buffered or from the fd).  For encode or non-gzip
           * formats a single Z_STREAM_END is terminal. */
          if (!encode && fmt == BZ_GZIP)
            {
              inflateReset (&s);
              /* What follows a member, by gzip's rules: EOF, another
                 member (magic 1f 8b), zero padding (ignored silently),
                 or trailing garbage (ignored with a warning). One stray
                 byte before EOF is an unexpected end of file. */
              while (s.avail_in < 2)
                {
                  if (s.avail_in)
                    memmove (inbuf, s.next_in, s.avail_in);
                  s.next_in = inbuf;
                  do
                    n = bos_read (in_fd, inbuf + s.avail_in, sizeof inbuf - s.avail_in);
                  while (n < 0 && errno == EINTR && !bz_interrupted ());
                  if (n < 0)
                    {
                      builtin_error ("read: %s", strerror (errno));
                      inflateEnd (&s);
                      return 1;
                    }
                  if (n == 0)
                    break;
                  s.avail_in += (uInt) n;
                }
              if (s.avail_in == 0)
                break;                /* EOF — all members processed */
              if (s.next_in[0] == 0)
                {
                  /* Zero padding (tape blocks) is ignored when nothing
                     else follows it. */
                  for (;;)
                    {
                      while (s.avail_in && s.next_in[0] == 0)
                        { s.next_in++; s.avail_in--; }
                      if (s.avail_in)
                        break;
                      do
                        n = bos_read (in_fd, inbuf, sizeof inbuf);
                      while (n < 0 && errno == EINTR && !bz_interrupted ());
                      if (n <= 0)
                        break;
                      s.next_in = inbuf;
                      s.avail_in = (uInt) n;
                    }
                  inflateEnd (&s);
                  if (n < 0)
                    {
                      builtin_error ("read: %s", strerror (errno));
                      return 1;
                    }
                  return s.avail_in ? BZ_GARBAGE : 0;
                }
              if (s.avail_in < 2)
                {
                  builtin_error ("unexpected end of file");
                  inflateEnd (&s);
                  return 1;
                }
              if (s.next_in[0] != 0x1f || s.next_in[1] != 0x8b)
                {
                  inflateEnd (&s);
                  return BZ_GARBAGE;
                }
              n = 1;                  /* more input may follow */
              continue;
            }
          /* Non-gzip or encode: single member is terminal. */
          break;
        }
      if (n == 0)
        break;
    }

  (encode ? deflateEnd : inflateEnd) (&s);
  return 0;
}

/* ---- xz / lzma (liblzma) -------------------------------------------- */
/* -C CHECK (xz --check) and -s (xz --single-stream); set per call. */
static lzma_check bz_xz_check = LZMA_CHECK_CRC64;
static int bz_xz_single = 0;
static int bz_xz_raw = 0;
static uint64_t bz_xz_block = 0;               /* -B BYTES: xz --block-size */
static const char *bz_xz_filters = NULL;       /* -F CHAIN: xz --filters */
/* -L SIZES: xz --block-list, in bytes; the last one repeats, and a last 0
   leaves the rest as one block. */
#define BZ_XZ_BLIST_MAX 64
static uint64_t bz_xz_blist[BZ_XZ_BLIST_MAX];
static int bz_xz_nblist = 0;
static const char *bz_xz_chains[10];
static unsigned bz_xz_chain_ids[BZ_XZ_BLIST_MAX];
/* -T N: 0 for as many threads as there are processors, +1 for the threaded
   encoder with one. It cuts the input into blocks and writes their sizes in
   the block headers, whatever the number; -T 1 is the plain encoder, which
   does neither. Without -T the plain one is used unless a filter chain or a
   block size asks for blocks. */
static int bz_xz_threaded = -1;               /* -1: no -T */
static uint32_t bz_xz_threads = 1;
static int bz_xz_adjust = 0;                  /* -a: fit the settings to -m */
static int bz_xz_quiet = 0;
static int bz_xz_sizes = 0;                   /* -v: report bytes in and out */
static uint32_t bz_xz_extreme = 0;            /* -x: xz --extreme */
static uint64_t bz_xz_memlimit = UINT64_MAX;  /* -m BYTES: memory limit for this operation */

/* xz's default block size for CHAIN, UINT64_MAX when it has none.
   liblzma before 5.6 does not export it; the documented rule is three
   times the LZMA2 dictionary, and at least 1 MiB. */
static uint64_t
bz_xz_default_block (const lzma_filter *chain)
{
#if LZMA_VERSION >= UINT32_C(50060002)
  return lzma_mt_block_size (chain);
#else
  for (; chain->id != LZMA_VLI_UNKNOWN; chain++)
    if (chain->id == LZMA_FILTER_LZMA2)
      {
        uint64_t size = (uint64_t) ((const lzma_options_lzma *) chain->options)->dict_size * 3;
        return size > (UINT64_C(1) << 20) ? size : UINT64_C(1) << 20;
      }
  return UINT64_MAX;
#endif
}

/* Bytes as xz words a memory limit: whole MiB, rounded up. */
#define BZ_XZ_MIB(b) ((unsigned long long) (((b) >> 20) + (((b) & 0xfffff) != 0)))

static int
bz_xz_too_small (uint64_t usage, uint64_t limit)
{
  builtin_error ("Memory usage limit is too low for the given filter setup.");
  builtin_error ("%llu MiB of memory is required. The limit is %llu MiB.",
                 BZ_XZ_MIB (usage), BZ_XZ_MIB (limit));
  return -1;
}

/* Lower the dictionary of CHAIN until it fits the limit, as xz does unless
   --no-adjust was given. */
static int
bz_xz_fit (lzma_filter *chain, uint64_t limit)
{
  uint64_t usage = lzma_raw_encoder_memusage (chain);
  lzma_options_lzma *opt = NULL;
  uint32_t was;
  int i;

  if (usage <= limit || usage == UINT64_MAX)
    return 0;
  for (i = 0; chain[i].id != LZMA_VLI_UNKNOWN; i++)
    if (chain[i].id == LZMA_FILTER_LZMA1 || chain[i].id == LZMA_FILTER_LZMA2)
      break;
  if (!bz_xz_adjust || chain[i].id == LZMA_VLI_UNKNOWN)
    return bz_xz_too_small (usage, limit);
  opt = chain[i].options;
  was = opt->dict_size;
  for (opt->dict_size &= ~UINT32_C (0xfffff); opt->dict_size >= (UINT32_C (1) << 20);
       opt->dict_size -= UINT32_C (1) << 20)
    {
      usage = lzma_raw_encoder_memusage (chain);
      if (usage <= limit)
        {
          if (!bz_xz_quiet)
            builtin_error ("Adjusted LZMA%d dictionary size from %llu MiB to %llu MiB to not exceed the memory usage limit of %llu MiB",
                           chain[i].id == LZMA_FILTER_LZMA2 ? 2 : 1, BZ_XZ_MIB (was),
                           BZ_XZ_MIB (opt->dict_size), BZ_XZ_MIB (limit));
          return 0;
        }
    }
  return bz_xz_too_small (usage, limit);
}

/* Set up S to encode: the filter chain (SPEC, or the preset), the memory
   limit and the number of threads. *PLAIN is set when the encoder does not
   cut blocks by itself. -1 with a message, or liblzma's status. */
static int
bz_xz_encoder (lzma_stream *s, const char *spec, int level, enum bz_format fmt, int *plain)
{
  lzma_filter chain[LZMA_FILTERS_MAX + 1];
  char preset[32];
  lzma_mt mt;
  uint64_t limit = bz_xz_memlimit, block;
  int pos = 0, i, rc, threaded = bz_xz_threaded;
  const char *err;

  *plain = 1;
  if (!spec)
    {
      snprintf (preset, sizeof preset, "lzma%d:preset=%d%s", fmt == BZ_LZMA ? 1 : 2,
                level, bz_xz_extreme ? "e" : "");
      spec = preset;
    }
  err = lzma_str_to_filters (spec, &pos, chain,
                             fmt == BZ_LZMA || bz_xz_raw ? LZMA_STR_ALL_FILTERS : 0, NULL);
  if (err)
    {
      builtin_error ("--filters: %s", err);
      return -1;
    }
  if (fmt == BZ_LZMA && (chain[0].id != LZMA_FILTER_LZMA1 || chain[1].id != LZMA_VLI_UNKNOWN))
    {
      lzma_filters_free (chain, NULL);
      return LZMA_OPTIONS_ERROR;
    }
  if (threaded < 0)
    threaded = (bz_xz_filters || bz_xz_block || bz_xz_nblist)
               && !(bz_xz_nblist && bz_xz_blist[bz_xz_nblist - 1] == 0);
  if (fmt == BZ_LZMA || bz_xz_raw)
    threaded = 0;

  if (threaded)
    {
      memset (&mt, 0, sizeof mt);
      mt.filters = chain;
      mt.check = bz_xz_check;
      /* The block size: the one asked for, or xz's default for the largest
         chain in use; less when every listed block is smaller. */
      block = bz_xz_block ? bz_xz_block : bz_xz_default_block (chain);
      for (i = 1; i < 10 && !bz_xz_block; i++)
        if (bz_xz_chains[i])
          {
            lzma_filter other[LZMA_FILTERS_MAX + 1];
            uint64_t size;
            if (lzma_str_to_filters (bz_xz_chains[i], &pos, other, 0, NULL))
              continue;
            size = bz_xz_default_block (other);
            if (size != UINT64_MAX && (block == UINT64_MAX || size > block)) block = size;
            lzma_filters_free (other, NULL);
          }
      if (bz_xz_nblist && bz_xz_blist[bz_xz_nblist - 1] != 0)
        {
          uint64_t largest = 0;
          for (i = 0; i < bz_xz_nblist; i++)
            if (bz_xz_blist[i] > largest) largest = bz_xz_blist[i];
          if (largest < block) block = largest;
        }
      mt.block_size = block == UINT64_MAX ? 0 : block;
      mt.threads = bz_xz_threads ? bz_xz_threads : lzma_cputhreads ();
      if (mt.threads == 0) mt.threads = 1;

      /* Fewer threads when they need too much memory: more than the limit,
         or than a quarter of the memory when neither was given. */
      int soft = bz_xz_threads == 0 && limit == UINT64_MAX;
      uint64_t cap = soft && lzma_physmem () ? lzma_physmem () / 4 : limit;
      uint64_t usage = lzma_stream_encoder_mt_memusage (&mt);
      while (usage > cap && usage != UINT64_MAX && mt.threads > 1)
        {
          mt.threads--;
          usage = lzma_stream_encoder_mt_memusage (&mt);
        }
      if (usage > cap && usage != UINT64_MAX && !soft)
        {
          if (!bz_xz_adjust)
            {
              lzma_filters_free (chain, NULL);
              return bz_xz_too_small (usage, limit);
            }
          if (!bz_xz_quiet)
            builtin_error ("Switching to single-threaded mode to not exceed the memory usage limit of %llu MiB",
                           BZ_XZ_MIB (limit));
          threaded = 0;
        }
    }

  if (threaded)
    {
      *plain = 0;
      rc = (int) lzma_stream_encoder_mt (s, &mt);
    }
  else if ((rc = bz_xz_fit (chain, limit)) == 0)
    rc = (int) (fmt == BZ_LZMA ? lzma_alone_encoder (s, chain[0].options)
                : bz_xz_raw ? lzma_raw_encoder (s, chain)
                : lzma_stream_encoder (s, chain, bz_xz_check));
  lzma_filters_free (chain, NULL);
  return rc;
}

/* -v: the bytes read and written, on stderr once the codec is done. */
static void
bz_xz_end (lzma_stream *s)
{
  if (bz_xz_sizes)
    fprintf (stderr, "sizes %llu %llu\n", (unsigned long long) s->total_in,
             (unsigned long long) s->total_out);
  lzma_end (s);
}

static int
bz_codec_xz (int in_fd, int out_fd, int encode, int level, enum bz_format fmt)
{
  lzma_stream s = LZMA_STREAM_INIT;
  unsigned char inbuf[BZ_BUFSZ], outbuf[BZ_BUFSZ];
  lzma_ret ret;
  ssize_t n = 0;

  if (level < 0) level = LZMA_PRESET_DEFAULT;
  if (level > 9) level = 9;

  unsigned first_id = bz_xz_nblist ? bz_xz_chain_ids[0] : 0;
  const char *first_chain = first_id ? bz_xz_chains[first_id] : bz_xz_filters;
  for (int i = 0; i < bz_xz_nblist; i++)
    if (bz_xz_chain_ids[i] && !bz_xz_chains[bz_xz_chain_ids[i]])
      { builtin_error ("undefined filter chain %u", bz_xz_chain_ids[i]); return 1; }

  int plain = 1;
  if (encode)
    {
      int rc = bz_xz_encoder (&s, first_chain, level, fmt, &plain);
      if (rc < 0)
        {
          lzma_end (&s);
          return 1;
        }
      ret = (lzma_ret) rc;
    }
  else if (fmt == BZ_LZMA)
    ret = lzma_alone_decoder (&s, bz_xz_memlimit);
  else if (bz_xz_raw)
    {
      lzma_filter chain[LZMA_FILTERS_MAX + 1];
      char preset[32];
      int pos = 0;
      snprintf (preset, sizeof preset, "lzma2:preset=%d", level);
      const char *err = lzma_str_to_filters (bz_xz_filters ? bz_xz_filters : preset, &pos, chain,
                                             LZMA_STR_ALL_FILTERS, NULL);
      if (err)
        {
          builtin_error ("--filters: %s", err);
          return 1;
        }
      ret = lzma_raw_decoder (&s, chain);
      lzma_filters_free (chain, NULL);
    }
  else
    ret = lzma_auto_decoder (&s, bz_xz_memlimit, bz_xz_single ? 0 : LZMA_CONCATENATED);
  if (ret != LZMA_OK)
    {
      builtin_error ("lzma init: code=%d", (int) ret);
      return 1;
    }

  lzma_action action = LZMA_RUN;
  s.next_in = NULL; s.avail_in = 0;
  s.next_out = outbuf; s.avail_out = sizeof outbuf;
  /* --block-list: the input offset where the current block ends; and the
     same for --block-size, which the threaded encoder sees to itself. */
  int blocks = encode && fmt == BZ_XZ && !bz_xz_raw;
  int bl_on = blocks && bz_xz_nblist;
  int bl_i = 0;
  uint64_t bl_fed = 0, bl_end = bl_on ? bz_xz_blist[0] : 0;
  uint64_t size_end = blocks && plain && bz_xz_block ? bz_xz_block : UINT64_MAX;
  if (bl_on && bl_end == 0) bl_on = 0;
  if (!bl_on) bl_end = UINT64_MAX;

  for (;;)
    {
      uint64_t cut = bl_end < size_end ? bl_end : size_end;
      if (action == LZMA_RUN && s.avail_in == 0 && bl_fed == cut)
        action = plain ? LZMA_FULL_FLUSH : LZMA_FULL_BARRIER;
      if (s.avail_in == 0 && action == LZMA_RUN)
        {
          size_t want = sizeof inbuf;
          if (cut - bl_fed < want) want = (size_t) (cut - bl_fed);
          n = bos_read (in_fd, inbuf, want);
          if (n > 0) bl_fed += (uint64_t) n;
          if (n < 0)
            {
              if (errno == EINTR && !bz_interrupted ()) continue;
              builtin_error ("read: %s", strerror (errno));
              bz_xz_end (&s);
              return 1;
            }
          s.next_in = inbuf;
          s.avail_in = (size_t) n;
          if (n == 0) action = LZMA_FINISH;
        }

      ret = lzma_code (&s, action);

      /* On an error too: what was decoded before a cut or damaged spot
         still reaches the reader, as xz's does (a5-060). */
      if (s.avail_out == 0 || ret != LZMA_OK)
        {
          size_t produced = sizeof outbuf - s.avail_out;
          unsigned char *p = outbuf;
          size_t left = produced;
          while (left > 0)
            {
              ssize_t w = write (out_fd, p, left);
              if (w <= 0)
                {
                  if (w < 0 && errno == EINTR && !bz_interrupted ()) continue;
                  if (w == 0) errno = EIO;
                  builtin_error ("write: %s", strerror (errno));
                  bz_xz_end (&s);
                  return 1;
                }
              p += w;
              left -= (size_t) w;
            }
          s.next_out = outbuf;
          s.avail_out = sizeof outbuf;
        }

      if (ret == LZMA_STREAM_END && (action == LZMA_FULL_BARRIER || action == LZMA_FULL_FLUSH))
        {
          /* That block is done: on to the next size in the list. */
          action = LZMA_RUN;
          if (size_end != UINT64_MAX) size_end = bl_fed + bz_xz_block;
          if (bl_fed != bl_end) continue;
          unsigned previous = bz_xz_chain_ids[bl_i];
          if (bl_i + 1 < bz_xz_nblist) bl_i++;
          unsigned id = bz_xz_chain_ids[bl_i];
          if (id != previous)
            {
              char preset[32];
              snprintf (preset, sizeof preset, "lzma2:preset=%d%s", level, bz_xz_extreme ? "e" : "");
              const char *spec = id ? bz_xz_chains[id] : bz_xz_filters ? bz_xz_filters : preset;
              lzma_filter chain[LZMA_FILTERS_MAX + 1];
              int pos;
              const char *err = lzma_str_to_filters (spec, &pos, chain, 0, NULL);
              if (err) { builtin_error ("--filters: %s", err); bz_xz_end (&s); return 1; }
              ret = lzma_raw_encoder_memusage (chain) > bz_xz_memlimit ? LZMA_MEMLIMIT_ERROR
                    : lzma_filters_update (&s, chain);
              lzma_filters_free (chain, NULL);
              if (ret != LZMA_OK)
                { builtin_error ("cannot switch filter chain: %d", (int) ret); bz_xz_end (&s); return 1; }
            }
          if (bz_xz_blist[bl_i] == 0) bl_end = UINT64_MAX;
          else bl_end += bz_xz_blist[bl_i];
          continue;
        }
      if (ret == LZMA_STREAM_END)
        {
          if (!encode && fmt == BZ_LZMA && !bz_xz_single)
            {
              if (!s.avail_in && action != LZMA_FINISH)
                {
                  do n = bos_read (in_fd, inbuf, 1); while (n < 0 && errno == EINTR && !bz_interrupted ());
                }
              else n = s.avail_in;
              if (n != 0)
                {
                  builtin_error ("lzma: %s", n < 0 ? strerror (errno) : "trailing data");
                  bz_xz_end (&s);
                  return 1;
                }
            }
          break;
        }
      if (ret != LZMA_OK)
        {
          builtin_error ("lzma: code=%d", (int) ret);
          bz_xz_end (&s);
          return 1;
        }
    }

  bz_xz_end (&s);
  return 0;
}

/* ---- zstd (libzstd) ------------------------------------------------- */
static int
bz_codec_zstd (int in_fd, int out_fd, int encode, int level)
{
  unsigned char inbuf[BZ_BUFSZ], outbuf[BZ_BUFSZ];
  ssize_t n = 0;

  if (encode)
    {
      ZSTD_CStream *cctx = ZSTD_createCStream ();
      if (!cctx) { builtin_error ("zstd: createCStream"); return 1; }
      if (level < 0) level = ZSTD_CLEVEL_DEFAULT;
      ZSTD_CCtx_setParameter (cctx, ZSTD_c_compressionLevel, level);

      for (;;)
        {
          n = bos_read (in_fd, inbuf, sizeof inbuf);
          if (n < 0)
            {
              if (errno == EINTR && !bz_interrupted ()) continue;
              builtin_error ("read: %s", strerror (errno));
              ZSTD_freeCStream (cctx); return 1;
            }
          ZSTD_inBuffer in = { inbuf, (size_t) n, 0 };
          ZSTD_EndDirective mode = (n == 0) ? ZSTD_e_end : ZSTD_e_continue;

          int finished;
          do
            {
              ZSTD_outBuffer out = { outbuf, sizeof outbuf, 0 };
              size_t rem = ZSTD_compressStream2 (cctx, &out, &in, mode);
              if (ZSTD_isError (rem))
                {
                  builtin_error ("zstd compress: %s", ZSTD_getErrorName (rem));
                  ZSTD_freeCStream (cctx); return 1;
                }
              unsigned char *p = outbuf;
              size_t left = out.pos;
              while (left > 0)
                {
                  ssize_t w = write (out_fd, p, left);
                  if (w <= 0)
                    {
                      if (w < 0 && errno == EINTR && !bz_interrupted ()) continue;
                      if (w == 0) errno = EIO;
                      builtin_error ("write: %s", strerror (errno));
                      ZSTD_freeCStream (cctx); return 1;
                    }
                  p += w; left -= (size_t) w;
                }
              finished = (mode == ZSTD_e_end) ? (rem == 0) : (in.pos == in.size);
            }
          while (!finished);

          if (n == 0) break;
        }
      ZSTD_freeCStream (cctx);
      return 0;
    }
  else
    {
      ZSTD_DStream *dctx = ZSTD_createDStream ();
      if (!dctx) { builtin_error ("zstd: createDStream"); return 1; }
      size_t remaining = 1;

      for (;;)
        {
          n = bos_read (in_fd, inbuf, sizeof inbuf);
          if (n < 0)
            {
              if (errno == EINTR && !bz_interrupted ()) continue;
              builtin_error ("read: %s", strerror (errno));
              ZSTD_freeDStream (dctx); return 1;
            }
          if (n == 0) break;
          ZSTD_inBuffer in = { inbuf, (size_t) n, 0 };
          ZSTD_outBuffer out;
          do
            {
              out = (ZSTD_outBuffer) { outbuf, sizeof outbuf, 0 };
              size_t rc = ZSTD_decompressStream (dctx, &out, &in);
              remaining = rc;
              if (ZSTD_isError (rc))
                {
                  builtin_error ("zstd decompress: %s", ZSTD_getErrorName (rc));
                  ZSTD_freeDStream (dctx); return 1;
                }
              unsigned char *p = outbuf;
              size_t left = out.pos;
              while (left > 0)
                {
                  ssize_t w = write (out_fd, p, left);
                  if (w <= 0)
                    {
                      if (w < 0 && errno == EINTR && !bz_interrupted ()) continue;
                      if (w == 0) errno = EIO;
                      builtin_error ("write: %s", strerror (errno));
                      ZSTD_freeDStream (dctx); return 1;
                    }
                  p += w; left -= (size_t) w;
                }
            }
          while (in.pos < in.size || (out.pos == out.size && remaining != 0));
        }
      ZSTD_freeDStream (dctx);
      if (remaining) { builtin_error ("zstd: truncated stream"); return 1; }
      return 0;
    }
}

/* ---- bzip2 (libbz2) ------------------------------------------------- */
/* Decoding follows bzip2 1.0.8: concatenated streams (pbzip2/lbzip2 output,
   or `bzip2 >> file`) decode one after another.  Bytes after a complete
   stream that do not start another one ("BZh" plus a block-size digit) are
   trailing garbage: bzip2 ignores them with a warning.  Returns 0, 1 after a
   diagnostic, or BZ_GARBAGE when garbage followed a complete stream. */
static int
bz_codec_bzip2 (int in_fd, int out_fd, int encode, int level, int force_copy, int verbose)
{
  bz_stream s;
  unsigned char inbuf[BZ_BUFSZ], outbuf[BZ_BUFSZ];
  int ret;
  ssize_t n = 0;
  int streams = 0;   /* complete streams decoded so far */
  int started = 0;   /* the current stream has consumed input */

  memset (&s, 0, sizeof s);   /* bzalloc/bzfree/opaque NULL → libc malloc */

  if (!encode && force_copy)
    {
      /* Keep the probed bytes also when stdin is a pipe. A partial BZh
         signature goes to the decoder so truncation stays an error. */
      size_t used = 0;
      while (used < 4)
        {
          n = bos_read (in_fd, inbuf + used, 4 - used);
          if (n < 0 && errno == EINTR && !bz_interrupted ()) continue;
          if (n < 0) { builtin_error ("read: %s", strerror (errno)); return 1; }
          if (!n) break;
          used += n;
        }
      if (memcmp (inbuf, "BZh", used < 3 ? used : 3) ||
          (used == 4 && (inbuf[3] < '1' || inbuf[3] > '9')))
        {
          for (;;)
            {
              size_t pos = 0;
              while (pos < used)
                {
                  ssize_t w = write (out_fd, inbuf + pos, used - pos);
                  if (w < 0 && errno == EINTR && !bz_interrupted ()) continue;
                  if (w <= 0) { builtin_error ("write failed"); return 1; }
                  pos += w;
                }
              do { n = bos_read (in_fd, inbuf, sizeof inbuf); } while (n < 0 && errno == EINTR && !bz_interrupted ());
              if (n < 0) { builtin_error ("read: %s", strerror (errno)); return 1; }
              if (!n) return 0;
              used = (size_t)n;
            }
        }
      s.next_in = (char *)inbuf;
      s.avail_in = (unsigned int)used;
      n = used;
    }

  if (encode)
    {
      if (level < 1) level = 9;      /* blockSize100k must be 1..9 */
      if (level > 9) level = 9;
      ret = BZ2_bzCompressInit (&s, level, 0, 0);
      if (ret != BZ_OK)
        { builtin_error ("bzip2 compressInit: error %d", ret); return 1; }
    }
  else
    {
      ret = BZ2_bzDecompressInit (&s, 0, 0);
      if (ret != BZ_OK)
        { builtin_error ("bzip2 decompressInit: error %d", ret); return 1; }
    }

  for (;;)
    {
      if (s.avail_in == 0)
        {
          n = bos_read (in_fd, inbuf, sizeof inbuf);
          if (n < 0)
            {
              if (errno == EINTR && !bz_interrupted ()) continue;
              builtin_error ("read: %s", strerror (errno));
              (encode ? BZ2_bzCompressEnd : BZ2_bzDecompressEnd) (&s);
              return 1;
            }
          s.next_in = (char *) inbuf;
          s.avail_in = (unsigned int) n;
          /* EOF between streams: every stream was complete. */
          if (!encode && n == 0 && streams > 0 && !started)
            {
              BZ2_bzDecompressEnd (&s);
              return 0;
            }
        }
      int action = (n == 0) ? BZ_FINISH : BZ_RUN;   /* encode side only */

      do
        {
          unsigned int before = s.avail_in;
          s.next_out = (char *) outbuf;
          s.avail_out = sizeof outbuf;
          ret = encode ? BZ2_bzCompress (&s, action) : BZ2_bzDecompress (&s);
          if (!encode && s.avail_in != before)
            started = 1;

          if (encode)
            {
              if (ret != BZ_RUN_OK && ret != BZ_FINISH_OK && ret != BZ_STREAM_END)
                {
                  builtin_error ("bzip2 compress: error %d", ret);
                  BZ2_bzCompressEnd (&s);
                  return 1;
                }
            }
          else
            {
              if (ret == BZ_DATA_ERROR_MAGIC && streams > 0)
                {
                  /* Not another stream: bzip2's "trailing garbage after
                     EOF ignored", which is not an error. */
                  BZ2_bzDecompressEnd (&s);
                  return BZ_GARBAGE;
                }
              if (ret != BZ_OK && ret != BZ_STREAM_END)
                {
                  builtin_error ("bzip2 decompress: %s",
                                 ret == BZ_DATA_ERROR_MAGIC ? "not a bzip2 file (bad magic number)"
                                 : ret == BZ_DATA_ERROR ? "data integrity error (CRC or stream corrupt)"
                                 : ret == BZ_MEM_ERROR ? "out of memory" : "decompression failed");
                  BZ2_bzDecompressEnd (&s);
                  return 1;
                }
            }

          size_t produced = sizeof outbuf - s.avail_out;
          if (produced > 0)
            {
              unsigned char *p = outbuf;
              size_t left = produced;
              while (left > 0)
                {
                  ssize_t w = write (out_fd, p, left);
                  if (w <= 0)
                    {
                      if (w < 0 && errno == EINTR && !bz_interrupted ()) continue;
                      if (w == 0) errno = EIO;
                      builtin_error ("write: %s", strerror (errno));
                      (encode ? BZ2_bzCompressEnd : BZ2_bzDecompressEnd) (&s);
                      return 1;
                    }
                  p += w;
                  left -= (size_t) w;
                }
            }
        }
      while (s.avail_out == 0 && ret != BZ_STREAM_END);

      if (ret == BZ_STREAM_END)
        {
          if (encode)
            break;             /* the one encoded stream is complete */
          /* Another stream may follow: keep the unread bytes and restart
             the decoder on them (BZ2_bzDecompressEnd leaves next_in). */
          char *next = s.next_in;
          unsigned int left = s.avail_in;
          streams++;
          started = 0;
          BZ2_bzDecompressEnd (&s);
          memset (&s, 0, sizeof s);
          ret = BZ2_bzDecompressInit (&s, 0, 0);
          if (ret != BZ_OK)
            { builtin_error ("bzip2 decompressInit: error %d", ret); return 1; }
          s.next_in = next;
          s.avail_in = left;
          if (n == 0 && left == 0)
            { BZ2_bzDecompressEnd (&s); return 0; }
          continue;
        }
      if (n == 0)
        break;
    }

  if (encode && verbose && ret == BZ_STREAM_END)
    {
      uint64_t bytes = ((uint64_t)s.total_in_hi32 << 32) | s.total_in_lo32;
      uint64_t compressed = ((uint64_t)s.total_out_hi32 << 32) | s.total_out_lo32;
      /* bzip2 1.0.8's widths: the caller has written "  NAME: " and the
         padding, and each figure brings its own leading space. */
      if (!bytes) fputs (" no data compressed.\n", stderr);
      else fprintf (stderr, "%6.3f:1, %6.3f bits/byte, %5.2f%% saved, %llu in, %llu out.\n",
                    (double)bytes / compressed, 8.0 * compressed / bytes,
                    100.0 * (1.0 - (double)compressed / bytes),
                    (unsigned long long)bytes, (unsigned long long)compressed);
    }
  (encode ? BZ2_bzCompressEnd : BZ2_bzDecompressEnd) (&s);
  if (ret != BZ_STREAM_END) { builtin_error ("bzip2: truncated stream (compressed file ends unexpectedly)"); return 1; }
  return 0;
}

/* ---- xz --list (-l -f xz) ------------------------------------------- */
/* Layout and wording follow xz 5.8's --list as documented in xz(1) (List
   mode, Robot mode) and as its output reads: a table by default, a per-file
   report with -v (streams and blocks tables) and -v -v (block headers,
   check values, filter chains, memory needed), and xz's tab-separated
   robot lines with -M. Numbers use the locale's digit grouping, as xz's
   human-readable output does; robot output never groups. */

/* Encoded XZ Utils versions, as robot mode prints them (stable = 2). */
#define BZ_XZ_VER_500 50000002u
#define BZ_XZ_VER_540 50040002u
#define BZ_XZ_VER_560 50060002u

struct bz_xz_totals
{
  uint64_t files, streams, blocks, compressed, uncompressed, padding, memusage;
  uint32_t checks, min_version;
  int all_sizes;
};

/* One block's header facts, for -v -v. */
struct bz_xz_block
{
  uint32_t header_size;
  char flags[3];
  uint64_t compressed;          /* compressed data, without header/check */
  uint64_t memusage;
  char *filters;
  char check[2 * LZMA_CHECK_SIZE_MAX + 1];
};

static const char *
bz_xz_group (uint64_t v, char *buf, size_t n)
{
  snprintf (buf, n, "%'llu", (unsigned long long) v);
  return buf;
}

/* The table's size column: bytes below 10000, else one decimal of the
   largest binary unit that keeps the value under 10000. */
static const char *
bz_xz_nicestr (uint64_t v, char *buf, size_t n)
{
  static const char units[][4] = { "B", "KiB", "MiB", "GiB", "TiB" };
  if (v < 10000)
    {
      char g[32];
      snprintf (buf, n, "%s B", bz_xz_group (v, g, sizeof g));
    }
  else
    {
      double d = (double) v;
      int unit = 0;
      do { d /= 1024.0; unit++; } while (d > 9999.9 && unit < 4);
      snprintf (buf, n, "%.1f %s", d, units[unit]);
    }
  return buf;
}

/* -v's size lines: the table form, plus the exact byte count when the
   table form is rounded ("21.7 KiB (22,256 B)"). */
static const char *
bz_xz_verbose_size (uint64_t v, char *buf, size_t n)
{
  char nice[48], g[32];
  bz_xz_nicestr (v, nice, sizeof nice);
  if (v < 10000)
    snprintf (buf, n, "%s", nice);
  else
    snprintf (buf, n, "%s (%s B)", nice, bz_xz_group (v, g, sizeof g));
  return buf;
}

static const char *
bz_xz_ratio (uint64_t comp, uint64_t uncomp, char *buf, size_t n)
{
  double r = uncomp ? (double) comp / (double) uncomp : 0.0;
  if (!uncomp || r > 9.999) return "---";
  snprintf (buf, n, "%.3f", r);
  return buf;
}

static const char *
bz_xz_check_name (int id, char *buf, size_t n)
{
  static const char *names[16] = { "None", "CRC32", NULL, NULL, "CRC64", NULL, NULL, NULL,
                                   NULL, NULL, "SHA-256", NULL, NULL, NULL, NULL, NULL };
  if (id >= 0 && id < 16 && names[id]) snprintf (buf, n, "%s", names[id]);
  else snprintf (buf, n, "Unknown-%d", id);
  return buf;
}

/* The checks in MASK by id, joined with SEP; "None" for an empty mask (as
   robot totals print when no file was listed). */
static const char *
bz_xz_checks (uint32_t mask, const char *sep, char *buf, size_t n)
{
  size_t used = 0;
  buf[0] = '\0';
  if (!mask)
    mask = 1u << LZMA_CHECK_NONE;
  for (int i = 0; i < 16; i++)
    {
      if (!(mask & (1u << i))) continue;
      char one[16];
      bz_xz_check_name (i, one, sizeof one);
      used += (size_t) snprintf (buf + used, used < n ? n - used : 0, "%s%s", used ? sep : "", one);
    }
  return buf;
}

static void
bz_xz_version_str (uint32_t v, char *buf, size_t n)
{
  snprintf (buf, n, "%u.%u.%u", v / 10000000u, v / 10000u % 1000u, v / 10u % 1000u);
}

/* Memory sizes in -v -v human output: whole MiB, rounded up. */
static const char *
bz_xz_mib (uint64_t v, char *buf, size_t n)
{
  char g[32];
  snprintf (buf, n, "%s MiB", bz_xz_group ((v + 1048575) / 1048576, g, sizeof g));
  return buf;
}

static void
bz_xz_row (uint64_t streams, uint64_t blocks, uint64_t comp, uint64_t uncomp,
           uint32_t checks, const char *name)
{
  char a[32], b[32], c[48], d[48], e[32], f[96];
  bz_xz_group (streams, a, sizeof a);
  bz_xz_group (blocks, b, sizeof b);
  printf ("%5s %7s  %11s  %11s  %5s  %-7s %s\n", a, b,
          bz_xz_nicestr (comp, c, sizeof c), bz_xz_nicestr (uncomp, d, sizeof d),
          bz_xz_ratio (comp, uncomp, e, sizeof e), bz_xz_checks (checks, ",", f, sizeof f), name);
}

/* Read a block's header and check value (-v -v). Returns 0, or -1 when the
   header cannot be read or decoded. */
static int
bz_xz_block_info (int fd, const lzma_index_iter *it, struct bz_xz_block *bi)
{
  uint8_t hdr[LZMA_BLOCK_HEADER_SIZE_MAX];
  lzma_filter filters[LZMA_FILTERS_MAX + 1];
  lzma_block block;
  lzma_check check = it->stream.flags->check;
  uint32_t csize = lzma_check_size (check);
  off_t at = (off_t) it->block.compressed_file_offset;

  memset (bi, 0, sizeof *bi);
  if (pread (fd, hdr, 1, at) != 1 || hdr[0] == 0)
    return -1;
  memset (&block, 0, sizeof block);
  block.version = 1;
  block.check = check;
  block.header_size = lzma_block_header_size_decode (hdr[0]);
  block.filters = filters;
  if (pread (fd, hdr, block.header_size, at) != (ssize_t) block.header_size
      || lzma_block_header_decode (&block, NULL, hdr) != LZMA_OK)
    return -1;
  bi->header_size = block.header_size;
  bi->flags[0] = block.compressed_size != LZMA_VLI_UNKNOWN ? 'c' : '-';
  bi->flags[1] = block.uncompressed_size != LZMA_VLI_UNKNOWN ? 'u' : '-';
  bi->flags[2] = '\0';
  bi->compressed = it->block.unpadded_size - block.header_size - csize;
  bi->memusage = lzma_raw_decoder_memusage (filters);
  if (lzma_str_from_filters (&bi->filters, filters, LZMA_STR_DECODER | LZMA_STR_GETOPT_LONG, NULL) != LZMA_OK)
    bi->filters = NULL;
  for (int i = 0; filters[i].id != LZMA_VLI_UNKNOWN; i++)
    free (filters[i].options);
  if (check == LZMA_CHECK_NONE || csize == 0)
    snprintf (bi->check, sizeof bi->check, "---");
  else
    {
      uint8_t cv[LZMA_CHECK_SIZE_MAX];
      if (pread (fd, cv, csize, (off_t) (it->block.compressed_file_offset + it->block.total_size - csize))
          != (ssize_t) csize)
        { free (bi->filters); bi->filters = NULL; return -1; }
      /* xz shows CRC32 and CRC64 as the integers they store little-endian,
         and other checks (SHA-256) byte by byte. */
      int rev = check == LZMA_CHECK_CRC32 || check == LZMA_CHECK_CRC64;
      for (uint32_t i = 0; i < csize; i++)
        snprintf (bi->check + 2 * i, 3, "%02x", cv[rev ? csize - 1 - i : i]);
    }
  return 0;
}

/* The oldest XZ Utils release that decodes a block's filter chain. */
static uint32_t
bz_xz_block_version (const char *filters)
{
  if (!filters) return BZ_XZ_VER_500;
  if (strstr (filters, "--riscv")) return BZ_XZ_VER_560;
  if (strstr (filters, "--arm64")) return BZ_XZ_VER_540;
  return BZ_XZ_VER_500;
}

/* Parse the stream indexes of every concatenated .xz stream, last to first,
   as xz --list does. Returns the combined index, or NULL after setting *MSG
   (and *WARN for a file that is skipped rather than failed). */
static lzma_index *
bz_xz_read_index (int fd, const char **msg, int *warn)
{
  struct stat st;
  uint8_t buf[LZMA_STREAM_HEADER_SIZE];
  static const uint8_t magic[6] = { 0xFD, '7', 'z', 'X', 'Z', 0 };

  if (fstat (fd, &st) < 0)
    { *msg = strerror (errno); return NULL; }
  if (S_ISDIR (st.st_mode))
    { *msg = "Is a directory, skipping"; *warn = 1; return NULL; }
  if (!S_ISREG (st.st_mode))
    { *msg = "Not a regular file, skipping"; *warn = 1; return NULL; }
  if (st.st_size == 0)
    { *msg = "File is empty"; return NULL; }
  if (st.st_size < 2 * LZMA_STREAM_HEADER_SIZE)
    { *msg = "Too small to be a valid .xz file"; return NULL; }
  if (pread (fd, buf, sizeof buf, 0) != (ssize_t) sizeof buf || memcmp (buf, magic, 6))
    { *msg = "File format not recognized"; return NULL; }
  lzma_index *combined = NULL;
  uint64_t pos = (uint64_t) st.st_size;
  int bad = 0;
  while (pos > 0 && !bad)
    {
      /* Stream Padding: multiples of four zero bytes after a stream. */
      uint64_t padding = 0;
      for (;;)
        {
          uint8_t w[4];
          if (pos < 4 || pread (fd, w, 4, (off_t) (pos - 4)) != 4) { bad = 1; break; }
          if (w[0] | w[1] | w[2] | w[3]) break;
          pos -= 4; padding += 4;
        }
      lzma_stream_flags footer, header;
      if (bad || pos < 2 * LZMA_STREAM_HEADER_SIZE
          || pread (fd, buf, sizeof buf, (off_t) (pos - LZMA_STREAM_HEADER_SIZE)) != (ssize_t) sizeof buf
          || lzma_stream_footer_decode (&footer, buf) != LZMA_OK
          || footer.backward_size > pos - 2 * LZMA_STREAM_HEADER_SIZE)
        { bad = 1; break; }
      size_t isize = (size_t) footer.backward_size;
      uint8_t *ibuf = malloc (isize);
      lzma_index *idx = NULL;
      uint64_t memlimit = UINT64_MAX;
      size_t in_pos = 0;
      if (!ibuf || pread (fd, ibuf, isize, (off_t) (pos - LZMA_STREAM_HEADER_SIZE - isize)) != (ssize_t) isize
          || lzma_index_buffer_decode (&idx, &memlimit, NULL, ibuf, &in_pos, isize) != LZMA_OK)
        { free (ibuf); bad = 1; break; }
      free (ibuf);
      uint64_t ssize = lzma_index_stream_size (idx);
      if (ssize > pos
          || pread (fd, buf, sizeof buf, (off_t) (pos - ssize)) != (ssize_t) sizeof buf
          || lzma_stream_header_decode (&header, buf) != LZMA_OK
          || lzma_stream_flags_compare (&header, &footer) != LZMA_OK
          || lzma_index_stream_flags (idx, &footer) != LZMA_OK
          || lzma_index_stream_padding (idx, padding) != LZMA_OK
          || (combined && lzma_index_cat (idx, combined, NULL) != LZMA_OK))
        { lzma_index_end (idx, NULL); bad = 1; break; }
      combined = idx;
      pos -= ssize;
    }
  if (bad || !combined)
    {
      if (combined) lzma_index_end (combined, NULL);
      *msg = "Compressed data is corrupt";
      return NULL;
    }
  return combined;
}

/* List one file. NTH/COUNT number it among the operands (-v headings).
   Returns 0, 1 for an error or 2 for a skipped file, after a diagnostic. */
static int
bz_xz_list_file (const char *path, int nth, int count, int verbose, int robot,
                 int quiet, int *headings, struct bz_xz_totals *t)
{
  const char *msg = NULL;
  int warn = 0, fd;
  lzma_index *idx = NULL;
  struct bz_xz_block *binfo = NULL;
  lzma_index_iter it;
  char a[64], b[64], c[64], d[64], e[64], f[96], g[64];

  if (verbose && !robot)
    {
      if (nth > 1)
        putchar ('\n');
      printf ("%s (%d/%d)\n", strcmp (path, "-") ? path : "(stdin)", nth, count);
    }
  if (!strcmp (path, "-"))
    {
      fflush (stdout);
      if (quiet < 2)
        builtin_error ("--list does not support reading from standard input");
      return 1;
    }
  fd = open (path, O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    msg = strerror (errno);
  else
    idx = bz_xz_read_index (fd, &msg, &warn);

  uint64_t nblocks = idx ? lzma_index_block_count (idx) : 0;
  uint64_t memusage = 0;
  uint32_t version = BZ_XZ_VER_500;
  int all_sizes = 1, checkw = 8;
  if (idx && verbose >= 2 && nblocks)
    {
      binfo = calloc ((size_t) nblocks, sizeof *binfo);
      if (!binfo)
        msg = strerror (ENOMEM);
      else
        {
          size_t k = 0;
          lzma_index_iter_init (&it, idx);
          while (!lzma_index_iter_next (&it, LZMA_INDEX_ITER_BLOCK) && k < nblocks)
            {
              if (bz_xz_block_info (fd, &it, &binfo[k]) < 0)
                { msg = "Compressed data is corrupt"; break; }
              if (binfo[k].memusage > memusage) memusage = binfo[k].memusage;
              if (strcmp (binfo[k].flags, "cu")) all_sizes = 0;
              uint32_t v = bz_xz_block_version (binfo[k].filters);
              if (v > version) version = v;
              k++;
            }
        }
    }
  if (fd >= 0)
    close (fd);
  if (msg)
    {
      if (binfo)
        {
          for (uint64_t k = 0; k < nblocks; k++) free (binfo[k].filters);
          free (binfo);
        }
      if (idx) lzma_index_end (idx, NULL);
      fflush (stdout);
      /* -q silences warnings (skipped files), -q -q errors as well. */
      if (quiet < (warn ? 1 : 2))
        builtin_error ("%s: %s", path, msg);
      return warn ? 2 : 1;
    }

  uint64_t streams = lzma_index_stream_count (idx);
  uint64_t comp = lzma_index_file_size (idx), uncomp = lzma_index_uncompressed_size (idx);
  uint32_t checks = lzma_index_checks (idx);
  uint64_t padding = 0;
  lzma_index_iter_init (&it, idx);
  while (!lzma_index_iter_next (&it, LZMA_INDEX_ITER_STREAM))
    {
      int w = 2 * (int) lzma_check_size (it.stream.flags->check);
      padding += it.stream.padding;
      if (w > checkw) checkw = w;
    }

  if (robot)
    {
      printf ("name\t%s\n", path);
      printf ("file\t%llu\t%llu\t%llu\t%llu\t%s\t%s\t%llu\n",
              (unsigned long long) streams, (unsigned long long) nblocks,
              (unsigned long long) comp, (unsigned long long) uncomp,
              bz_xz_ratio (comp, uncomp, e, sizeof e), bz_xz_checks (checks, ",", f, sizeof f),
              (unsigned long long) padding);
      if (verbose)
        {
          lzma_index_iter_init (&it, idx);
          while (!lzma_index_iter_next (&it, LZMA_INDEX_ITER_STREAM))
            printf ("stream\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t%s\t%s\t%llu\n",
                    (unsigned long long) it.stream.number, (unsigned long long) it.stream.block_count,
                    (unsigned long long) it.stream.compressed_offset,
                    (unsigned long long) it.stream.uncompressed_offset,
                    (unsigned long long) it.stream.compressed_size,
                    (unsigned long long) it.stream.uncompressed_size,
                    bz_xz_ratio (it.stream.compressed_size, it.stream.uncompressed_size, e, sizeof e),
                    bz_xz_check_name (it.stream.flags->check, g, sizeof g),
                    (unsigned long long) it.stream.padding);
          size_t k = 0;
          lzma_index_iter_init (&it, idx);
          while (!lzma_index_iter_next (&it, LZMA_INDEX_ITER_BLOCK))
            {
              printf ("block\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t%s\t%s",
                      (unsigned long long) it.stream.number,
                      (unsigned long long) it.block.number_in_stream,
                      (unsigned long long) it.block.number_in_file,
                      (unsigned long long) it.block.compressed_file_offset,
                      (unsigned long long) it.block.uncompressed_file_offset,
                      (unsigned long long) it.block.total_size,
                      (unsigned long long) it.block.uncompressed_size,
                      bz_xz_ratio (it.block.total_size, it.block.uncompressed_size, e, sizeof e),
                      bz_xz_check_name (it.stream.flags->check, g, sizeof g));
              if (binfo)
                {
                  struct bz_xz_block *bi = &binfo[k++];
                  printf ("\t%s\t%u\t%s\t%llu\t%llu\t%s", bi->check, bi->header_size, bi->flags,
                          (unsigned long long) bi->compressed, (unsigned long long) bi->memusage,
                          bi->filters ? bi->filters : "");
                }
              putchar ('\n');
            }
          if (verbose >= 2)
            printf ("summary\t%llu\t%s\t%u\n", (unsigned long long) memusage,
                    all_sizes ? "yes" : "no", version);
        }
    }
  else if (!verbose)
    {
      if (!*headings)
        {
          puts ("Strms  Blocks   Compressed Uncompressed  Ratio  Check   Filename");
          *headings = 1;
        }
      bz_xz_row (streams, nblocks, comp, uncomp, checks, path);
    }
  else
    {
      printf ("  %-19s%s\n", "Streams:", bz_xz_group (streams, a, sizeof a));
      printf ("  %-19s%s\n", "Blocks:", bz_xz_group (nblocks, a, sizeof a));
      printf ("  %-19s%s\n", "Compressed size:", bz_xz_verbose_size (comp, a, sizeof a));
      printf ("  %-19s%s\n", "Uncompressed size:", bz_xz_verbose_size (uncomp, a, sizeof a));
      printf ("  %-19s%s\n", "Ratio:", bz_xz_ratio (comp, uncomp, e, sizeof e));
      printf ("  %-19s%s\n", "Check:", bz_xz_checks (checks, ", ", f, sizeof f));
      printf ("  %-19s%s\n", "Stream Padding:", bz_xz_verbose_size (padding, a, sizeof a));
      puts ("  Streams:");
      printf ("    %6s %9s %15s %15s %15s %15s  %5s  %-10s %7s\n", "Stream", "Blocks",
              "CompOffset", "UncompOffset", "CompSize", "UncompSize", "Ratio", "Check", "Padding");
      lzma_index_iter_init (&it, idx);
      while (!lzma_index_iter_next (&it, LZMA_INDEX_ITER_STREAM))
        {
          char p[64];
          printf ("    %6s %9s %15s %15s %15s %15s  %5s  %-10s %7s\n",
                  bz_xz_group (it.stream.number, a, sizeof a),
                  bz_xz_group (it.stream.block_count, b, sizeof b),
                  bz_xz_group (it.stream.compressed_offset, c, sizeof c),
                  bz_xz_group (it.stream.uncompressed_offset, d, sizeof d),
                  bz_xz_group (it.stream.compressed_size, g, sizeof g),
                  bz_xz_group (it.stream.uncompressed_size, f, sizeof f),
                  bz_xz_ratio (it.stream.compressed_size, it.stream.uncompressed_size, e, sizeof e),
                  bz_xz_check_name (it.stream.flags->check, p, sizeof p),
                  bz_xz_group (it.stream.padding, p + 32, 32));
        }
      if (nblocks)
        {
          puts ("  Blocks:");
          if (binfo)
            printf ("    %6s %9s %15s %15s %15s %15s  %5s  %-10s %-*s  %6s  %-5s %15s  %10s  %s\n",
                    "Stream", "Block", "CompOffset", "UncompOffset", "TotalSize", "UncompSize",
                    "Ratio", "Check", checkw, "CheckVal", "Header", "Flags", "CompSize",
                    "MemUsage", "Filters");
          else
            printf ("    %6s %9s %15s %15s %15s %15s  %5s  %s\n", "Stream", "Block",
                    "CompOffset", "UncompOffset", "TotalSize", "UncompSize", "Ratio", "Check");
          size_t k = 0;
          lzma_index_iter_init (&it, idx);
          while (!lzma_index_iter_next (&it, LZMA_INDEX_ITER_BLOCK))
            {
              char p[32];
              printf ("    %6s %9s %15s %15s %15s %15s  %5s  ",
                      bz_xz_group (it.stream.number, a, sizeof a),
                      bz_xz_group (it.block.number_in_stream, b, sizeof b),
                      bz_xz_group (it.block.compressed_file_offset, c, sizeof c),
                      bz_xz_group (it.block.uncompressed_file_offset, d, sizeof d),
                      bz_xz_group (it.block.total_size, g, sizeof g),
                      bz_xz_group (it.block.uncompressed_size, f, sizeof f),
                      bz_xz_ratio (it.block.total_size, it.block.uncompressed_size, e, sizeof e));
              bz_xz_check_name (it.stream.flags->check, p, sizeof p);
              if (!binfo)
                {
                  printf ("%s\n", p);
                  continue;
                }
              struct bz_xz_block *bi = &binfo[k++];
              printf ("%-10s %-*s  %6u  %-5s %15s  %10s  %s\n", p, checkw, bi->check,
                      bi->header_size, bi->flags, bz_xz_group (bi->compressed, a, sizeof a),
                      bz_xz_mib (bi->memusage, b, sizeof b), bi->filters ? bi->filters : "");
            }
        }
      if (verbose >= 2)
        {
          bz_xz_version_str (version, g, sizeof g);
          printf ("  %-19s%s\n", "Memory needed:", bz_xz_mib (memusage, a, sizeof a));
          printf ("  %-19s%s\n", "Sizes in headers:", all_sizes ? "Yes" : "No");
          printf ("  Minimum XZ Utils version: %s\n", g);
        }
    }

  t->files++; t->streams += streams; t->blocks += nblocks; t->padding += padding;
  t->compressed += comp; t->uncompressed += uncomp; t->checks |= checks;
  if (memusage > t->memusage) t->memusage = memusage;
  if (version > t->min_version) t->min_version = version;
  if (!all_sizes) t->all_sizes = 0;
  if (binfo)
    {
      for (uint64_t k = 0; k < nblocks; k++) free (binfo[k].filters);
      free (binfo);
    }
  lzma_index_end (idx, NULL);
  return 0;
}

static int
bz_xz_list (WORD_LIST *list, int verbose, int robot, int quiet)
{
  int headings = 0, rc = 0, count = 0, nth = 0;
  struct bz_xz_totals t = { 0 };
  char a[64], e[32], f[96], g[32];

  t.all_sizes = 1;
  t.min_version = BZ_XZ_VER_500;
  for (WORD_LIST *p = list; p; p = p->next)
    count++;
  /* Standard input alone is refused before anything is listed; among other
     operands it fails in its turn. */
  if (!list || (count == 1 && !strcmp (list->word->word, "-")))
    {
      if (quiet < 2)
        builtin_error ("--list does not support reading from standard input");
      rc = 1;
      list = NULL;
    }
  for (; list; list = list->next)
    {
      int r = bz_xz_list_file (list->word->word, ++nth, count, verbose, robot, quiet,
                                &headings, &t);
      if (r == 1 || (r == 2 && rc == 0))
        rc = r;
    }
  if (robot)
    {
      printf ("totals\t%llu\t%llu\t%llu\t%llu\t%s\t%s\t%llu\t%llu",
              (unsigned long long) t.streams, (unsigned long long) t.blocks,
              (unsigned long long) t.compressed, (unsigned long long) t.uncompressed,
              bz_xz_ratio (t.compressed, t.uncompressed, e, sizeof e),
              bz_xz_checks (t.checks, ",", f, sizeof f), (unsigned long long) t.padding,
              (unsigned long long) t.files);
      if (verbose >= 2)
        printf ("\t%llu\t%s\t%u", (unsigned long long) t.memusage,
                t.all_sizes ? "yes" : "no", t.min_version);
      putchar ('\n');
    }
  else if (t.files > 1 && !verbose)
    {
      char files[48];
      puts ("-------------------------------------------------------------------------------");
      snprintf (files, sizeof files, "%s files", bz_xz_group (t.files, g, sizeof g));
      bz_xz_row (t.streams, t.blocks, t.compressed, t.uncompressed, t.checks, files);
    }
  else if (t.files > 1)
    {
      printf ("\nTotals:\n");
      printf ("  %-19s%s\n", "Number of files:", bz_xz_group (t.files, a, sizeof a));
      printf ("  %-19s%s\n", "Streams:", bz_xz_group (t.streams, a, sizeof a));
      printf ("  %-19s%s\n", "Blocks:", bz_xz_group (t.blocks, a, sizeof a));
      printf ("  %-19s%s\n", "Compressed size:", bz_xz_verbose_size (t.compressed, a, sizeof a));
      printf ("  %-19s%s\n", "Uncompressed size:", bz_xz_verbose_size (t.uncompressed, a, sizeof a));
      printf ("  %-19s%s\n", "Ratio:", bz_xz_ratio (t.compressed, t.uncompressed, e, sizeof e));
      printf ("  %-19s%s\n", "Check:", bz_xz_checks (t.checks, ", ", f, sizeof f));
      printf ("  %-19s%s\n", "Stream Padding:", bz_xz_verbose_size (t.padding, a, sizeof a));
      if (verbose >= 2)
        {
          bz_xz_version_str (t.min_version, g, sizeof g);
          printf ("  %-19s%s\n", "Memory needed:", bz_xz_mib (t.memusage, a, sizeof a));
          printf ("  %-19s%s\n", "Sizes in headers:", t.all_sizes ? "Yes" : "No");
          printf ("  Minimum XZ Utils version: %s\n", g);
        }
    }
  fflush (stdout);
  return rc;
}

/* ---- bash builtin entry --------------------------------------------- */
int
zlib_builtin (WORD_LIST *list)
{
  int opt;
  int encode = 0;          /* default: decode */
  int level = -1;          /* default per format */
  enum bz_format fmt = BZ_GZIP;
  int explicit_format = 0;
  const char *path = NULL;
  int in_fd = -1;
  int close_in = 0;
  int list_mode = 0, list_verbose = 0, list_robot = 0, list_quiet = 0;
  int force_copy = 0;
  int garbage_status = 0;  /* -g: trailing garbage is exit status 2 */

  bz_xz_check = LZMA_CHECK_CRC64;
  bz_xz_single = 0;
  bz_xz_raw = 0;
  bz_xz_memlimit = UINT64_MAX;
  bz_xz_block = 0;
  bz_xz_filters = NULL;
  memset (bz_xz_chains, 0, sizeof bz_xz_chains);
  bz_xz_nblist = 0;
  bz_xz_threaded = -1;
  bz_xz_threads = 1;
  bz_xz_adjust = bz_xz_quiet = bz_xz_sizes = 0;
  bz_xz_extreme = 0;
  reset_internal_getopt ();
  /* Single-char flags. -1..-9 also valid (level shortcuts). */
  while ((opt = internal_getopt (list, "edgplvqMzRrsaxC:m:f:B:F:L:T:0123456789")) != -1)
    {
      switch (opt)
        {
        case 's': bz_xz_single = 1; break;
        case 'a': bz_xz_adjust = 1; break;
        case 'x': bz_xz_extreme = 1; break;
        case 'T':
          {
            const char *p = list_optarg + (list_optarg[0] == '+');
            char *e = NULL;
            unsigned long v = strtoul (p, &e, 10);
            if (*p < '0' || *p > '9' || *e || v > 16384)
              {
                builtin_error ("%s: invalid number of threads", list_optarg);
                return (EX_USAGE);
              }
            bz_xz_threads = (uint32_t) v;
            bz_xz_threaded = v != 1 || p != list_optarg;
            break;
          }
        case 'B':
          {
            char *e = NULL;
            unsigned long long v = strtoull (list_optarg, &e, 10);
            if (e == list_optarg || *e)
              {
                builtin_error ("%s: invalid block size", list_optarg);
                return (EX_USAGE);
              }
            bz_xz_block = (uint64_t) v;
            break;
          }
        case 'F':
          if (list_optarg[0] >= '1' && list_optarg[0] <= '9' && list_optarg[1] == '=')
            bz_xz_chains[list_optarg[0] - '0'] = list_optarg + 2;
          else bz_xz_filters = list_optarg;
          break;
        case 'L':
          {
            const char *p = list_optarg;
            bz_xz_nblist = 0;
            while (*p)
              {
                char *e = NULL;
                unsigned id = 0;
                if (*p >= '0' && *p <= '9' && p[1] == ':') { id = *p - '0'; p += 2; }
                unsigned long long v = strtoull (p, &e, 10);
                if (e == p || (*e && *e != ',') || bz_xz_nblist == BZ_XZ_BLIST_MAX)
                  {
                    builtin_error ("%s: invalid block list", list_optarg);
                    return (EX_USAGE);
                  }
                bz_xz_chain_ids[bz_xz_nblist] = id;
                bz_xz_blist[bz_xz_nblist++] = (uint64_t) v;
                p = *e ? e + 1 : e;
              }
            break;
          }
        case 'r': bz_xz_raw = 1; break;
        case 'm':
          {
            char *e = NULL;
            unsigned long long v = strtoull (list_optarg, &e, 10);
            if (e == list_optarg || *e)
              {
                builtin_error ("%s: invalid memory limit", list_optarg);
                return (EX_USAGE);
              }
            bz_xz_memlimit = v ? (uint64_t) v : UINT64_MAX;
            break;
          }
        case 'C':
          if      (strcmp (list_optarg, "none")   == 0) bz_xz_check = LZMA_CHECK_NONE;
          else if (strcmp (list_optarg, "crc32")  == 0) bz_xz_check = LZMA_CHECK_CRC32;
          else if (strcmp (list_optarg, "crc64")  == 0) bz_xz_check = LZMA_CHECK_CRC64;
          else if (strcmp (list_optarg, "sha256") == 0) bz_xz_check = LZMA_CHECK_SHA256;
          else
            {
              builtin_error ("%s: unsupported integrity check type", list_optarg);
              return (EX_USAGE);
            }
          break;
        case 'l': list_mode = 1; break;
        case 'v': list_verbose++; bz_xz_sizes = 1; break;
        case 'M': list_robot = 1; break;
        case 'q': list_quiet++; bz_xz_quiet = 1; break;
        case 'p': force_copy = 1; break;
        case 'g': garbage_status = 1; break;
        case 'e': encode = 1; break;
        case 'd': encode = 0; break;
        case 'z': fmt = BZ_ZLIB;    explicit_format = 1; break;
        case 'R': fmt = BZ_DEFLATE; explicit_format = 1; break;
        case 'f':
          {
            const char *fname = list_optarg;
            if      (strcmp (fname, "gzip")    == 0) fmt = BZ_GZIP;
            else if (strcmp (fname, "xz")      == 0) fmt = BZ_XZ;
            else if (strcmp (fname, "lzma")    == 0) fmt = BZ_LZMA;
            else if (strcmp (fname, "zstd")    == 0) fmt = BZ_ZSTD;
            else if (strcmp (fname, "zlib")    == 0) fmt = BZ_ZLIB;
            else if (strcmp (fname, "deflate") == 0) fmt = BZ_DEFLATE;
            else if (strcmp (fname, "bzip2")   == 0) fmt = BZ_BZIP2;
            else if (strcmp (fname, "bz2")     == 0) fmt = BZ_BZIP2;
            else
              {
                builtin_error ("unknown format: %s (use gzip/xz/zstd/bzip2/zlib/deflate)", fname);
                return (EX_USAGE);
              }
            explicit_format = 1;
            break;
          }
        case '0': case '1': case '2': case '3': case '4':
        case '5': case '6': case '7': case '8': case '9':
          level = opt - '0';
          break;
        CASE_HELPOPT;
        default:
          builtin_usage ();
          return (EX_USAGE);
        }
    }
  list = loptend;

  if (list_mode)
    {
      if (fmt != BZ_XZ || encode)
        {
          builtin_error ("-l lists .xz files only (use -l -f xz FILE...)");
          return (EX_USAGE);
        }
      return bz_xz_list (list, list_verbose, list_robot, list_quiet);
    }

  /* Optional FILE arg. "-" or absent → stdin. */
  if (list != 0)
    {
      path = list->word->word;
      if (list->next != 0)
        {
          builtin_error ("at most one FILE argument is accepted");
          return (EX_USAGE);
        }
    }
  if (path == NULL || (path[0] == '-' && path[1] == '\0'))
    in_fd = STDIN_FILENO;
  else
    {
      in_fd = open (path, O_RDONLY);
      if (in_fd < 0)
        {
          builtin_error ("%s: %s", path, strerror (errno));
          return (EXECUTION_FAILURE);
        }
      close_in = 1;
    }

  (void) explicit_format;  /* reserved for future "auto-detect from
                              filename" mode; keeps -Wunused quiet. */

  int rc;
  switch (fmt)
    {
    case BZ_GZIP:
    case BZ_ZLIB:
    case BZ_DEFLATE:
      rc = bz_codec_zlib (in_fd, STDOUT_FILENO, encode, level, fmt);
      break;
    case BZ_XZ:
    case BZ_LZMA:
      rc = bz_codec_xz   (in_fd, STDOUT_FILENO, encode, level, fmt);
      break;
    case BZ_ZSTD:
      rc = bz_codec_zstd (in_fd, STDOUT_FILENO, encode, level);
      break;
    case BZ_BZIP2:
      rc = bz_codec_bzip2 (in_fd, STDOUT_FILENO, encode, level, force_copy, list_verbose);
      break;
    default:
      rc = 1;
    }

  if (close_in) close (in_fd);
  fflush (stdout);
  if (rc == BZ_GARBAGE)
    {
      /* Everything before the garbage decoded. -g leaves the diagnostic
         to the caller (gzip/bzip2 name the file); otherwise warn here.
         gzip treats it as a warning (status 2), bzip2 as success. */
      if (garbage_status)
        return 2;
      builtin_error (fmt == BZ_BZIP2 ? "trailing garbage after EOF ignored"
                                     : "decompression OK, trailing garbage ignored");
      return fmt == BZ_BZIP2 ? EXECUTION_SUCCESS : 2;
    }
  return rc == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
}

char *zlib_doc[] = {
  "Multi-format compression / decompression — wraps libz / liblzma /",
  "libzstd via FD-level read(2)/write(2). Output bytes flow through",
  "stdout (NUL-safe at the FD layer); pipe to binhex if you need to",
  "round-trip through a bash variable.",
  "",
  "Without -e: decode (default).",
  "With    -e: encode.",
  "Decoding streams output; bytes emitted before an integrity error remain visible.",
  "",
  "Formats (-f NAME, default gzip):",
  "    gzip      RFC 1952 (the universal default)",
  "    xz        .xz container; auto-decodes .xz and legacy .lzma",
  "    lzma      legacy .lzma-alone stream",
  "    zstd      RFC 8478",
  "    bzip2     .bz2 (alias bz2); concatenated streams decode in turn",
  "    zlib      RFC 1950 (raw zlib wrap, NOT gzip)",
  "    deflate   RFC 1951 (raw bit stream, no wrap)",
  "  Shortcuts: -z = -f zlib, -R = -f deflate.",
  "  Gzip decode handles concatenated (multi-member) .gz files.",
  "",
  "Trailing data after a complete gzip member or bzip2 stream that does not",
  "start another one is ignored, as gzip and bzip2 do: gzip warns",
  "\"decompression OK, trailing garbage ignored\" and returns 2 (zero padding",
  "alone is ignored silently); bzip2 warns \"trailing garbage after EOF",
  "ignored\" and returns 0. With -g no warning is printed and both return 2,",
  "so a wrapper can name the file in its own diagnostic.",
  "",
  "List mode: -l -f xz FILE... prints xz --list's table (streams, blocks,",
  "  sizes, ratio, check) for each .xz file, with totals for several files.",
  "  -v adds xz -lv's per-file report with stream and block tables; -v -v",
  "  (xz -lvv) also reads each block header: check value, header size, size",
  "  flags, filter chain, memory needed and minimum XZ Utils version. -M",
  "  prints xz --robot --list's tab-separated name/file/stream/block/summary/",
  "  totals lines. A directory or non-regular file is skipped (status 2).",
  "  -q drops the skip warnings, -q -q every diagnostic (statuses stay).",
  "",
  "xz: -C CHECK picks the integrity check written by -e (none, crc32,",
  "  crc64 (default), sha256); -s decodes only the first stream; -r reads",
  "  and writes raw LZMA2 data with no container (xz --format=raw);",
  "  -m BYTES limits the memory used (decoding: liblzma code 6 when reached;",
  "  -e: an error, or with -a fewer threads and a smaller dictionary).",
  "  -T N encodes with N threads (0: one per processor, +1: the threaded",
  "  encoder with one thread) and writes block sizes in the headers, as xz",
  "  does unless told -T1. -x is xz --extreme. With -v the last line on",
  "  standard error is \"sizes IN OUT\", the bytes read and written.",
  "  -B BYTES starts a new xz block every BYTES of input (xz --block-size),",
  "  and -F CHAIN encodes with that filter chain (xz --filters syntax, e.g.",
  "  \"x86 lzma2:preset=6\"); both record the chain in the stream.",
  "  -L N1,N2,... ends xz blocks after N1, N2, ... bytes (xz --block-list);",
  "  the last size repeats, and a last 0 leaves the rest as one block.",
  "",
  "Compression levels: -1 (fastest) to -9 (max) for gzip/zlib/xz.",
  "  zstd accepts -1..-22 (use -f zstd -N).",
  "",
  "Examples:",
  "    zlib < foo.gz > foo                 # gunzip-equivalent",
  "    zlib -e -1 < foo > foo.gz           # fastest gzip",
  "    zlib -f xz < foo.xz > foo",
  "    zlib -f lzma < foo.lzma > foo",
  "    zlib -e -f zstd -3 < foo > foo.zst",
  "",
  "See /docs/bash/COMPRESSION-LIMIT.txt for the ceiling this breaks.",
  (char *) NULL
};

struct builtin zlib_struct = {
  "zlib",
  zlib_builtin,
  BUILTIN_ENABLED,
  zlib_doc,
  "zlib [-e|-d] [-g] [-f FORMAT|-z|-R] [-C CHECK] [-s] [-r] [-m BYTES] [-B BYTES] [-F CHAIN] [-L SIZES] [-T N] [-a] [-x] [-N] [FILE] | zlib -l [-v [-v]] [-M] [-q [-q]] -f xz FILE...",
  0
};
