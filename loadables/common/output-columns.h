/* SPDX-License-Identifier: MIT */
#ifndef BOS_OUTPUT_COLUMNS_H
#define BOS_OUTPUT_COLUMNS_H

#include <string.h>
#include <strings.h>

/* Resolve a comma list once, preserving order and repeated fields. */
struct bos_columns {
  int count;
  int index[128];
};

static int
bos_select_columns (struct bos_columns *cols, const char *list,
                    const char *const *names, int n)
{
  if (*list == '+')
    ++list;
  else
    cols->count = 0;
  for (;;)
    {
      size_t len = strcspn (list, ",");
      int col = 0;
      while (col < n && (strlen (names[col]) != len ||
                         strncasecmp (list, names[col], len)))
        col++;
      if (col == n)
        { builtin_error ("unknown column: %.*s", (int) len, list); return -1; }
      if (cols->count == sizeof cols->index / sizeof cols->index[0])
        { builtin_error ("too many output columns"); return -1; }
      cols->index[cols->count++] = col;
      if (!list[len]) return 0;
      list += len + 1;
    }
}
#endif
