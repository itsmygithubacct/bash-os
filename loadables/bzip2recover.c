/* SPDX-License-Identifier: MIT AND bzip2-1.0.6 */
/* Block boundary rules, output naming and diagnostics
   adapted from bzip2recover.c in bzip2 1.0.8 and changed for Bash OS.
   Copyright (C) 1996-2019 Julian Seward

   This program, "bzip2", the associated library "libbzip2", and all
   documentation, are copyright (C) 1996-2019 Julian R Seward.  All
   rights reserved.

   Redistribution and use in source and binary forms, with or without
   modification, are permitted provided that the following conditions
   are met:

   1. Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.

   2. The origin of this software must not be misrepresented; you must
      not claim that you wrote the original software.  If you use this
      software in a product, an acknowledgment in the product
      documentation would be appreciated but is not required.

   3. Altered source versions must be plainly marked as such, and must
      not be misrepresented as being the original software.

   4. The name of the author may not be used to endorse or promote
      products derived from this software without specific prior written
      permission.

   THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS
   OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
   WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
   ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
   DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
   DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
   GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
   INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
   WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
   NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
   SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
/* bzip2recover.c — bzip2recover(1) as a bash builtin.
 *
 *   bzip2recover damaged_file_name
 *
 * A .bz2 stream is a bit stream: every compressed block starts with the
 * 48-bit marker 0x314159265359 and the stream ends with 0x177245385090,
 * neither aligned to a byte. The first pass scans a byte at a time and
 * notes where each marker ends; a stretch between two markers of at least
 * 131 bits is taken as a block. The second pass copies each block's bits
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
#include "temp-files.h"

#define BR_MAX_BLOCKS 50000
#define BR_MAX_NAME 2000
#define BR_HEADER UINT64_C(0x314159265359)
#define BR_END UINT64_C(0x177245385090)

struct br_block { uint64_t start, end; }; /* exclusive end, in bits */

static int
br_error (const char *prog, const char *name, const char *action)
{
  if (!bos_stopped ())
    fprintf (stderr, "%s: I/O error %s `%s', possible reason follows.\n"
             "%s: %s\n%s: warning: output file(s) may be incomplete.\n",
             prog, action, name, prog, strerror (errno), prog);
  return -1;
}

/* At most one marker ends in any byte. The preceding byte is entirely
   inside it, so most bytes need no bit-by-bit comparisons. */
static int
br_scan (int fd, const char *prog, const char *name, struct br_block **blocks)
{
  unsigned char buf[65536], possible[256] = { 0 };
  uint64_t window = 0, bits = 0, start = 0;
  int markers = 0, count = 0, capacity = 0;
  for (int shift = 0; shift < 8; shift++)
    {
      possible[(BR_HEADER >> (8 - shift)) & 255] = 1;
      possible[(BR_END >> (8 - shift)) & 255] = 1;
    }
  while (!bos_stopped ())
    {
      ssize_t n = read (fd, buf, sizeof buf);
      if (n < 0 && errno == EINTR) continue;
      if (n < 0) return br_error (prog, name, "reading");
      if (!n) break;
      for (ssize_t i = 0; i < n; i++)
        {
          window = (window << 8) | buf[i];
          bits += 8;
          if (!possible[(window >> 8) & 255]) continue;
          for (int shift = 0; shift < 8; shift++)
            {
              uint64_t marker = (window >> shift) & UINT64_C(0xffffffffffff);
              if (marker != BR_HEADER && marker != BR_END) continue;
              uint64_t next = bits - shift;
              if (next < 48) continue;
              /* Adjacent markers have no payload. Check before subtracting. */
              if (markers && next >= start + 48 + 131)
                {
                  if (count == capacity)
                    {
                      capacity = capacity ? 2 * capacity : 16;
                      if (capacity > BR_MAX_BLOCKS) capacity = BR_MAX_BLOCKS;
                      struct br_block *p = realloc (*blocks, capacity * sizeof *p);
                      if (!p) return br_error (prog, name, "reading");
                      *blocks = p;
                    }
                  (*blocks)[count++] = (struct br_block) { start, next - 48 };
                  fprintf (stderr, "   block %d runs from %llu to %llu\n", count,
                           (unsigned long long) start, (unsigned long long) (next - 49));
                }
              if (++markers > BR_MAX_BLOCKS)
                {
                  fprintf (stderr, "%s: `%s' appears to contain more than %d blocks\n"
                           "%s: and cannot be handled.  To fix, increase\n"
                           "%s: BZ_MAX_HANDLED_BLOCKS in bzip2recover.c, and recompile.\n",
                           prog, name, BR_MAX_BLOCKS, prog, prog);
                  return -1;
                }
              start = next;
              break;
            }
        }
    }
  if (bos_stopped ()) return -1;
  if (markers && bits + 1 - start >= 40)
    fprintf (stderr, "   block %d runs from %llu to %llu (incomplete)\n",
             markers, (unsigned long long) start, (unsigned long long) bits);
  if (!count)
    fprintf (stderr, "%s: sorry, I couldn't find any block boundaries.\n", prog);
  return count;
}

static int
br_write (int fd, const unsigned char *data, size_t len)
{
  while (len && !bos_stopped ())
    {
      ssize_t n = write (fd, data, len);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) return -1;
      data += n;
      len -= n;
    }
  return len ? -1 : 0;
}

/* Shift each input byte pair once. The last partial byte shares its low
   bits with the end marker. A single block's CRC is also its stream CRC. */
static int
br_copy (int fd, int out, struct br_block block)
{
  static const unsigned char header[] = { 'B', 'Z', 'h', '9', 0x31, 0x41, 0x59, 0x26, 0x53, 0x59 };
  unsigned char buf[65537], tail[11] = { 0x17, 0x72, 0x45, 0x38, 0x50, 0x90 };
  uint64_t pos = block.start / 8, left = block.end - block.start;
  unsigned shift = block.start % 8, rem = left % 8;
  if (br_write (out, header, sizeof header)) return -1;
  while (left)
    {
      size_t whole = left / 8 > 65535 ? 65535 : (size_t) (left / 8);
      int last = left / 8 == whole;
      size_t bytes = whole + (last && rem);
      size_t need = bytes + (shift != 0), have = 0;
      while (have < need)
        {
          if (bos_stopped ()) return -1;
          ssize_t n = pread (fd, buf + have, need - have, (off_t) (pos + have));
          if (n < 0 && errno == EINTR) continue;
          if (n <= 0)
            {
              if (!n) errno = EIO;
              return -1;
            }
          have += n;
        }
      if (shift)
        for (size_t i = 0; i < bytes; i++)
          buf[i] = (buf[i] << shift) | (buf[i + 1] >> (8 - shift));
      if (pos == block.start / 8) memcpy (tail + 6, buf, 4);
      if (br_write (out, buf, whole)) return -1;
      if (last)
        {
          if (rem)
            {
              for (int i = 10; i > 0; i--)
                tail[i] = (tail[i] >> rem) | (tail[i - 1] << (8 - rem));
              tail[0] = (tail[0] >> rem) | (buf[whole] & (255 << (8 - rem)));
            }
          break;
        }
      pos += whole;
      left -= whole * 8;
    }
  return br_write (out, tail, 10 + (rem != 0));
}

int
bzip2recover_builtin (WORD_LIST *list)
{
  const char *prog = bos_shim_prog_name ("bzip2recover");
  struct br_block *blocks = NULL;
  int status = 1;
  fprintf (stderr, "bzip2recover 1.0.8: extracts blocks from damaged .bz2 files.\n");
  if (!list || list->next)
    {
      fprintf (stderr, "%s: usage is `%s damaged_file_name'.\n", prog, prog);
      fprintf (stderr, "\trestrictions on size of recovered file: None\n");
      return 1;
    }
  const char *name = list->word->word;
  size_t len = strlen (name);
  if (len >= BR_MAX_NAME - 20)
    {
      fprintf (stderr, "%s: supplied filename is suspiciously (>= %zu chars) long.  Bye!\n", prog, len);
      return 1;
    }
  int fd = open (name, O_RDONLY | O_CLOEXEC | O_NOCTTY);
  if (fd < 0)
    {
      if (!bos_stopped ()) fprintf (stderr, "%s: can't read `%s'\n", prog, name);
      QUIT;
      return 1;
    }
  fprintf (stderr, "%s: searching for block boundaries ...\n", prog);
  int count = br_scan (fd, prog, name, &blocks);
  if (count < 1) goto done;

  fprintf (stderr, "%s: splitting into blocks\n", prog);
  const char *base = strrchr (name, '/');
  base = base ? base + 1 : name;
  const char *suffix = len >= 4 && !strcmp (name + len - 4, ".bz2") ? "" : ".bz2";
  for (int i = 0; i < count; i++)
    {
      char file[BR_MAX_NAME + 16];
      if (bos_stopped ()) goto done;
      snprintf (file, sizeof file, "%.*srec%05d%s%s", (int) (base - name), name, i + 1, base, suffix);
      fprintf (stderr, "   writing block %d to `%s' ...\n", i + 1, file);
      sigset_t before;
      bos_temp_hold (&before);
      int out = open (file, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
      if (out >= 0) bos_temp_add (AT_FDCWD, file);
      sigprocmask (SIG_SETMASK, &before, NULL);
      if (out < 0)
        {
          if (!bos_stopped ()) fprintf (stderr, "%s: can't write `%s'\n", prog, file);
          goto done;
        }
      int failed = br_copy (fd, out, blocks[i]);
      if (close (out)) failed = 1;
      if (failed || bos_stopped ())
        {
          br_error (prog, file, "writing");
          unlink (file);
          bos_temp_done (file);
          goto done;
        }
      bos_temp_done (file);
    }
  fprintf (stderr, "%s: finished\n", prog);
  status = 0;
done:
  free (blocks);
  close (fd);
  QUIT;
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
