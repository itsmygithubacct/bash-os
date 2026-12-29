/* SPDX-License-Identifier: MIT */
/* Inputs for the zstd and lz4 benchmarks. A combined run still starts a
   new block at each file boundary. Keep file I/O outside timed sections. */
#ifndef BASHOS_ZSTD_LZ4_BENCH_H
#define BASHOS_ZSTD_LZ4_BENCH_H

#define BENCH_LIMIT (128u << 20)
struct bench_input {
  const char *name;
  char label[32], *data;
  size_t *ends, size, largest;
  int count;
};

static void
bench_release (struct bench_input *b)
{
  free (b->data);
  free (b->ends);
}

/* On failure, *failed names the input that could not be loaded. */
static int
bench_load (struct bench_input *b, const char *const *files, int count,
            unsigned percent, int verbose, const char **failed)
{
  size_t room = 0;
  b->count = count ? count : 1;
  *failed = count ? files[0] : "Synthetic";
  b->ends = calloc ((size_t) b->count, sizeof *b->ends);
  if (!b->ends) return -1;
  if (!count)
    {
      uint32_t seed = 1;
      b->name = "Synthetic";
      b->ends[0] = b->size = b->largest = 10000000;
      b->data = malloc (b->size);
      if (!b->data) return -1;
      for (size_t i = 0; i < b->size; i++)
        {
          seed = 1664525u * seed + 1013904223u;
          b->data[i] = i >= 4096 && i % 100 < percent ? b->data[i - 4096] : (char) (seed >> 24);
        }
      return 0;
    }
  snprintf (b->label, sizeof b->label, "%2d files", count);
  b->name = count == 1 ? files[0] : b->label;
  for (int i = 0; i < count; i++)
    {
      struct stat st;
      *failed = files[i];
      if (bos_stopped () || stat (files[i], &st) || !S_ISREG (st.st_mode) || st.st_size < 0
          || (uintmax_t) st.st_size > BENCH_LIMIT - b->size) return -1;
      size_t len = (size_t) st.st_size;
      if (len > b->largest) b->largest = len;
      if (b->size + len > room)
        {
          room = room ? room : 16384;
          while (room < b->size + len) room *= 2;
          char *more = realloc (b->data, room);
          if (!more) return -1;
          b->data = more;
        }
      if (len)
        {
          FILE *f = fopen (files[i], "rb");
          if (!f) return -1;
          if (verbose) printf ("Loading %s...       \r", files[i]);
          size_t got = bos_fread (b->data + b->size, 1, len, f);
          fclose (f);
          if (got != len) return -1;
        }
      b->size += len;
      b->ends[i] = b->size;
    }
  return 0;
}
#endif
