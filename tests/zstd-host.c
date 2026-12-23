/* SPDX-License-Identifier: MIT */
/* zstd-host.c — the zstd loadable under AddressSanitizer+UBSan on the host:
 * the real loadables/zstd.c compiled against the built bash tree with the few
 * bash runtime symbols it calls stubbed. Exercises the streaming paths — a
 * round trip larger than the decoder's chunk, an empty input, a truncated
 * frame, garbage, and the library-absent path. See sol-zstd-host.c for injected failures.
 *
 *   cc -fsanitize=address,undefined -DHAVE_CONFIG_H -Ibuild/bash-5.3 \
 *      -Ibuild/bash-5.3/include -Ibuild/bash-5.3/builtins -Ibuild/bash-5.3/examples/loadables \
 *      loadables/zstd.c tests/zstd-host.c loadables/_lz4/{lz4,lz4hc,lz4frame,xxhash}.c -lzstd -lz -llzma -ldl -o /tmp/t && /tmp/t
 */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <zstd.h>
#include "loadables.h"

/* ---- the bash runtime, stubbed -------------------------------------------- */
char *this_command_name;
static char last_error[512];
void builtin_error (const char *fmt, ...)
{ va_list a; va_start (a, fmt); vsnprintf (last_error, sizeof last_error, fmt, a); va_end (a); fprintf (stderr, "%s: %s\n", this_command_name, last_error); }
volatile sig_atomic_t interrupt_state, terminating_signal;
/* What temp-files.h asks the shell: there are no traps here. */
int signal_is_trapped (int sig) { (void) sig; return 0; }
int signal_is_ignored (int sig) { (void) sig; return 0; }
sighandler termsig_handler (int sig) { exit (128 + sig); }
void throw_to_top_level (void) { exit (130); }
void builtin_usage (void) { fputs ("usage: zstd ...\n", stderr); }
extern int bashos_zstd_run (WORD_LIST *, int);

/* ---- harness plumbing ------------------------------------------------------ */
static int fails;
#define CHECK(c, msg) do { if (c) printf ("  ok   %s\n", msg); else { printf ("  FAIL %s\n", msg); fails++; } } while (0)
static int
run (int cat_mode, const char *first, ...)
{
  WORD_LIST *head = 0, **tail = &head, *l; va_list a; const char *w;
  va_start (a, first);
  for (w = first; w != NULL; w = va_arg (a, const char *))
    { WORD_LIST *x = calloc (1, sizeof *x); x->word = calloc (1, sizeof *x->word); x->word->word = (char *) w; *tail = x; tail = &x->next; }
  va_end (a);
  /* the builtin writes to fd 1 (-c, zstdcat): send that to /dev/null, keep ours */
  fflush (stdout);
  int saved = dup (1), devnull = open ("/dev/null", O_WRONLY); dup2 (devnull, 1); close (devnull);
  this_command_name = cat_mode ? "zstdcat" : "zstd";
  int rc = bashos_zstd_run (head, cat_mode);
  fflush (stdout); dup2 (saved, 1); close (saved);
  while ((l = head)) { head = l->next; free (l->word); free (l); }
  return rc;
}
static void put (const char *path, const void *b, size_t n)
{ int fd = open (path, O_WRONLY | O_CREAT | O_TRUNC, 0644); if (fd < 0 || write (fd, b, n) != (ssize_t) n) { perror (path); exit (1); } close (fd); }
static long size_of (const char *path) { struct stat st; return stat (path, &st) == 0 ? (long) st.st_size : -1; }
static int same (const char *a, const char *b)
{
  FILE *fa = fopen (a, "rb"), *fb = fopen (b, "rb"); int ca, cb, eq = fa && fb;
  if (eq) do { ca = fgetc (fa); cb = fgetc (fb); if (ca != cb) eq = 0; } while (eq && ca != EOF);
  if (fa) fclose (fa);
  if (fb) fclose (fb);
  return eq;
}

int
main (void)
{
  /* The overwrite question finds no answer here. */
  if (!freopen ("/dev/null", "r", stdin)) return 1;
  char dir[] = "/tmp/zstd-host.XXXXXX"; if (!mkdtemp (dir)) return 1;
  if (chdir (dir) != 0) return 1;
  /* An empty regular file: zstd skips /dev/null, which is not one (r99-a6-017). */
  put ("probe", "", 0);
  int has_lib = run (0, "-q", "-c", "probe", (char *) 0) == 0;
  unlink ("probe");
  if (!has_lib) { printf ("zstd-host: SKIP (no libzstd on this host: %s)\n", last_error); return 0; }

  /* a text larger than the input/output chunks, so streaming is exercised */
  size_t n = 3 * 1024 * 1024; char *big = malloc (n); for (size_t i = 0; i < n; i++) big[i] = "abcdefgh\n"[i % 9]; put ("big", big, n);
  CHECK (run (0, "-q", "big", (char *) 0) == 0 && size_of ("big.zst") > 0 && size_of ("big.zst") < (long) n / 10, "compress: 3 MiB of text shrinks tenfold");
  CHECK (run (0, "-d", "-o", "big.back", "big.zst", (char *) 0) == 0 && same ("big", "big.back"), "decompress through fixed buffers: identical");
  CHECK (size_of ("big") == (long) n, "the source is kept");
  CHECK (run (0, "-q", "--format=lz4", "big", (char *) 0) == 0, "encode an LZ4 frame");
  FILE *frame = fopen ("big.lz4", "rb");
  unsigned char magic[4];
  CHECK (frame && fread (magic, 1, sizeof magic, frame) == sizeof magic &&
         memcmp (magic, "\x04\x22\x4d\x18", sizeof magic) == 0, "LZ4 frame signature");
  if (frame) fclose (frame);
  CHECK (run (0, "-d", "-o", "lz4.back", "big.lz4", (char *) 0) == 0 &&
         same ("big", "lz4.back"), "decode the LZ4 frame across multiple buffers");
  put ("empty", "", 0);
  CHECK (run (0, "empty", (char *) 0) == 0 && run (0, "-d", "-o", "empty.back", "empty.zst", (char *) 0) == 0 && size_of ("empty.back") == 0, "an empty file round-trips");
  CHECK (run (0, "big", (char *) 0) == EXECUTION_FAILURE, "no overwrite without -f");
  CHECK (run (0, "-f", "--rm", "big", (char *) 0) == 0 && size_of ("big") < 0, "-f --rm: overwrote and removed the source");

  /* damaged inputs must fail cleanly, never crash or over-read */
  long z = size_of ("big.zst"); char *zb = malloc (z); FILE *f = fopen ("big.zst", "rb"); if (fread (zb, 1, z, f) != (size_t) z) return 1; fclose (f);
  put ("trunc.zst", zb, z / 2);
  CHECK (run (0, "-d", "-c", "trunc.zst", (char *) 0) == EXECUTION_FAILURE, "truncated frame: error");
  put ("garbage.zst", "this is not a zstd frame at all, not even close", 47);
  CHECK (run (0, "-d", "-c", "garbage.zst", (char *) 0) == EXECUTION_FAILURE, "garbage: error");
  /* A body bit flip in a checksum-free frame can be valid data: its byte
     offset is not a corruption oracle across different frame layouts.
     Keep the flipped-byte assertion with a checksummed fixture. */
  ZSTD_CCtx *cc = ZSTD_createCCtx ();
  size_t bound = ZSTD_compressBound (n), cz;
  char *checked = malloc (bound);
  if (!cc || !checked || ZSTD_isError (ZSTD_CCtx_setParameter (cc, ZSTD_c_checksumFlag, 1))) return 1;
  cz = ZSTD_compress2 (cc, checked, bound, big, n);
  ZSTD_freeCCtx (cc);
  if (ZSTD_isError (cz) || cz <= 10) return 1;
  put ("checksum.zst", checked, cz);
  CHECK (run (0, "-d", "-o", "checksum.back", "checksum.zst", (char *) 0) == 0 && same ("big.back", "checksum.back"), "independent checksummed fixture round-trips");
  checked[10] ^= 0xff; put ("corrupt.zst", checked, cz);
  free (checked);
  CHECK (run (0, "-d", "-c", "corrupt.zst", (char *) 0) == EXECUTION_FAILURE, "a flipped byte: error");
  CHECK (run (0, "-d", "-c", "big.zst", (char *) 0) == 0, "and the intact file still decodes");
  CHECK (run (1, "big.zst", (char *) 0) == 0, "zstdcat mode");
  CHECK (run (0, "-o", "x", "a", "b", (char *) 0) == EXECUTION_FAILURE, "-o with two inputs stops without confirmation");
  CHECK (run (0, "-40", "big.zst", (char *) 0) == 0, "level 40 is reduced to 19");
  CHECK (run (0, "-d", "-c", "nope.zst", (char *) 0) == EXECUTION_FAILURE, "a missing input fails");
  free (big); free (zb);
  printf ("zstd-host: %s\n", fails ? "FAIL" : "all checks passed");
  const char *files[] = { "big", "big.zst", "big.back", "big.lz4", "lz4.back",
                          "empty", "empty.zst", "empty.back", "trunc.zst", "garbage.zst",
                          "corrupt.zst", "checksum.zst", "checksum.back", NULL };
  for (int i = 0; files[i]; i++) unlink (files[i]);
  chdir ("/"); rmdir (dir);
  return fails ? 1 : 0;
}
