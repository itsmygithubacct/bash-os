/* SPDX-License-Identifier: MIT */
/* bzip2recover.c — bzip2recover(1) as a bash builtin.
 *
 *   bzip2recover damaged_file_name
 *
 * A .bz2 stream is a bit stream: every compressed block starts with the
 * 48-bit marker 0x314159265359 and the stream ends with 0x177245385090,
 * neither aligned to a byte. The first pass reads the file bit by bit and
 * notes where each marker ends; a stretch between two markers of at least
 * 130 bits is taken as a block. The second pass copies each block's bits
 * into recNNNNNname.bz2 (next to the input) behind a "BZh9" header and a
 * block marker, and ends it with the end-of-stream marker and the combined
 * CRC, which for a single block is that block's own CRC: the 32 bits that
 * follow its marker. A damaged block then fails alone when decompressed,
 * and the others can be recovered. The progress lines on stderr, the file
 * names and the exit status are those of bzip2 1.0.8's program.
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
#include <stdint.h>
#include "loadables.h"
#include "utility-signal.h"
#include "shim-prog-name.h"

#define BR_MAX_BLOCKS 50000
#define BR_MAX_NAME 2000

/* Bits from a file descriptor, most significant first; 2 at end. */
struct br_in { int fd; unsigned char buf[65536]; size_t n, pos; int bit; };

static int
br_bit (struct br_in *b)
{
  int v;
  if (b->bit == 0)
    {
      if (b->pos == b->n)
        {
          ssize_t r;
          do r = read (b->fd, b->buf, sizeof b->buf); while (r < 0 && errno == EINTR && !bos_program_is_dead ());
          if (r <= 0) return 2;
          if (bos_program_is_dead ()) return 2;
          b->n = (size_t) r; b->pos = 0;
        }
      b->bit = 8;
    }
  b->bit--;
  v = (b->buf[b->pos] >> b->bit) & 1;
  if (b->bit == 0) b->pos++;
  return v;
}

struct br_out { int fd; unsigned char buf[65536]; size_t n; unsigned acc; int nbits; int err; };

static void
br_flush (struct br_out *o)
{
  size_t off = 0;
  while (off < o->n && !o->err)
    {
      ssize_t w = write (o->fd, o->buf + off, o->n - off);
      if (w < 0) { if (errno == EINTR) continue; o->err = 1; break; }
      off += (size_t) w;
    }
  o->n = 0;
}

static void
br_putbit (struct br_out *o, int bit)
{
  o->acc = (o->acc << 1) | (unsigned) (bit & 1);
  if (++o->nbits == 8)
    {
      o->buf[o->n++] = (unsigned char) o->acc;
      o->acc = 0; o->nbits = 0;
      if (o->n == sizeof o->buf) br_flush (o);
    }
}

static void
br_putbyte (struct br_out *o, unsigned c)
{
  for (int i = 7; i >= 0; i--) br_putbit (o, (int) (c >> i) & 1);
}

static int
br_close (struct br_out *o)
{
  while (o->nbits) br_putbit (o, 0);
  br_flush (o);
  if (close (o->fd) < 0) o->err = 1;
  return o->err ? -1 : 0;
}

static int
ends_bz2 (const char *s)
{
  size_t n = strlen (s);
  return n >= 4 && !strcmp (s + n - 4, ".bz2");
}

static int
is_marker (uint32_t hi, uint32_t lo)
{
  return ((hi & 0xffff) == 0x3141 && lo == 0x59265359)
      || ((hi & 0xffff) == 0x1772 && lo == 0x45385090);
}

int
bzip2recover_builtin (WORD_LIST *list)
{
  const char *prog = bos_shim_prog_name ("bzip2recover"), *name;
  static uint64_t bstart[BR_MAX_BLOCKS + 2], bend[BR_MAX_BLOCKS + 2];
  static uint64_t rbstart[BR_MAX_BLOCKS], rbend[BR_MAX_BLOCKS];
  struct br_in *in = NULL;
  struct br_out *out = NULL;
  uint64_t bits = 0;
  uint32_t hi = 0, lo = 0, crc = 0;
  int cur = 0, nrb = 0, wr = 0, b, status = 0;

  fprintf (stderr, "bzip2recover 1.0.8: extracts blocks from damaged .bz2 files.\n");
  if (!list || list->next)
    {
      fprintf (stderr, "%s: usage is `%s damaged_file_name'.\n", prog, prog);
      fprintf (stderr, "\trestrictions on size of recovered file: None\n");
      return 1;
    }
  name = list->word->word;
  if (strlen (name) >= BR_MAX_NAME - 20)
    {
      fprintf (stderr, "%s: supplied filename is suspiciously (>= %d chars) long.  Bye!\n",
               prog, (int) strlen (name));
      return 1;
    }
  in = xmalloc (sizeof *in);
  memset (in, 0, sizeof *in);
  if ((in->fd = open (name, O_RDONLY)) < 0)
    {
      fprintf (stderr, "%s: can't read `%s'\n", prog, name);
      free (in);
      return 1;
    }

  /* Pass 1: where the blocks are. */
  fprintf (stderr, "%s: searching for block boundaries ...\n", prog);
  bstart[0] = 0;
  for (;;)
    {
      b = br_bit (in);
      bits++;
      if (b == 2)
        {
          if (bits >= bstart[cur] && bits - bstart[cur] >= 40)
            {
              bend[cur] = bits - 1;
              if (cur > 0)
                fprintf (stderr, "   block %d runs from %llu to %llu (incomplete)\n",
                         cur, (unsigned long long) bstart[cur], (unsigned long long) bend[cur]);
            }
          else
            cur--;
          break;
        }
      hi = (hi << 1) | (lo >> 31);
      lo = (lo << 1) | (uint32_t) (b & 1);
      if (is_marker (hi, lo))
        {
          bend[cur] = bits > 49 ? bits - 49 : 0;
          if (cur > 0 && bend[cur] - bstart[cur] >= 130)
            {
              fprintf (stderr, "   block %d runs from %llu to %llu\n", nrb + 1,
                       (unsigned long long) bstart[cur], (unsigned long long) bend[cur]);
              rbstart[nrb] = bstart[cur];
              rbend[nrb] = bend[cur];
              nrb++;
            }
          if (cur >= BR_MAX_BLOCKS)
            {
              fprintf (stderr, "%s: `%s' appears to contain more than %d blocks\n", prog, name, BR_MAX_BLOCKS);
              fprintf (stderr, "%s: and cannot be handled.  To fix, increase\n", prog);
              fprintf (stderr, "%s: BZ_MAX_HANDLED_BLOCKS in bzip2recover.c, and recompile.\n", prog);
              status = 1;
              goto done;
            }
          cur++;
          bstart[cur] = bits;
        }
      if ((bits & 0xfffff) == 0) QUIT;
    }
  close (in->fd);
  in->fd = -1;
  if (nrb < 1)
    {
      fprintf (stderr, "%s: sorry, I couldn't find any block boundaries.\n", prog);
      status = 1;
      goto done;
    }

  /* Pass 2: copy each block out. */
  fprintf (stderr, "%s: splitting into blocks\n", prog);
  if ((in->fd = open (name, O_RDONLY)) < 0)
    {
      fprintf (stderr, "%s: can't read `%s'\n", prog, name);
      status = 1;
      goto done;
    }
  in->n = in->pos = 0; in->bit = 0;
  out = xmalloc (sizeof *out);
  memset (out, 0, sizeof *out);
  out->fd = -1;
  hi = lo = 0;
  bits = 0;
  for (;;)
    {
      b = br_bit (in);
      if (b == 2) break;
      hi = (hi << 1) | (lo >> 31);
      lo = (lo << 1) | (uint32_t) (b & 1);
      if (bits == 47 + rbstart[wr])
        crc = (hi << 16) | (lo >> 16);
      if (out->fd >= 0 && bits >= rbstart[wr] && bits <= rbend[wr])
        br_putbit (out, b);
      bits++;
      if (bits == rbend[wr] + 1)
        {
          if (out->fd >= 0)
            {
              static const unsigned char eos[6] = { 0x17, 0x72, 0x45, 0x38, 0x50, 0x90 };
              for (int i = 0; i < 6; i++) br_putbyte (out, eos[i]);
              for (int i = 24; i >= 0; i -= 8) br_putbyte (out, (crc >> i) & 0xff);
              int cr = br_close (out);
              out->fd = -1;
              if (cr < 0)
                {
                  fprintf (stderr, "%s: I/O error writing a recovered block\n", prog);
                  status = 1;
                  goto done;
                }
            }
          if (wr + 1 >= nrb) break;
          wr++;
        }
      else if (bits == rbstart[wr])
        {
          static const unsigned char hdr[10] = { 'B', 'Z', 'h', '9', 0x31, 0x41, 0x59, 0x26, 0x53, 0x59 };
          const char *base = strrchr (name, '/');
          char *fn = xmalloc (strlen (name) + 32), *p;
          int ofs;
          base = base ? base + 1 : name;
          ofs = (int) (base - name);
          sprintf (fn, "%.*s%s%5d%s", ofs, name, "rec", wr + 1, base);
          for (p = fn; *p; p++) if (*p == ' ') *p = '0';
          if (!ends_bz2 (fn)) strcat (fn, ".bz2");
          fprintf (stderr, "   writing block %d to `%s' ...\n", wr + 1, fn);
          memset (out, 0, sizeof *out);
          out->fd = open (fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
          if (out->fd < 0)
            {
              fprintf (stderr, "%s: can't write `%s'\n", prog, fn);
              out->fd = -1;
              free (fn);
              status = 1;
              goto done;
            }
          free (fn);
          for (int i = 0; i < 10; i++) br_putbyte (out, hdr[i]);
        }
      if ((bits & 0xfffff) == 0) QUIT;
    }
  fprintf (stderr, "%s: finished\n", prog);

done:
  if (out && out->fd >= 0) close (out->fd);
  if (in->fd >= 0) close (in->fd);
  free (in);
  free (out);
  return status;
}

char *bzip2recover_doc[] = {
  "Split a damaged .bz2 file into one file per compressed block.",
  "",
  "Finds each block of FILE by its marker, searching bit by bit, and writes",
  "it as a complete one-block stream named recNNNNNFILE.bz2 beside FILE.",
  "Decompressing those files one by one recovers the blocks that are",
  "intact. Progress is reported on standard error. Existing rec files are",
  "never overwritten.",
  "",
  "Exit status: 0 when the blocks were written, 1 otherwise.",
  (char *)NULL
};

struct builtin bzip2recover_struct = {
  "bzip2recover", bzip2recover_builtin, BUILTIN_ENABLED, bzip2recover_doc,
  "bzip2recover damaged_file_name", 0
};
