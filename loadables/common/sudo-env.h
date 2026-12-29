/* SPDX-License-Identifier: MIT AND ISC */
/* Wildcard and name/value boundary handling adapted from
   sudo 1.9.16p2 plugins/sudoers/env_pattern.c.
 *
 * Copyright (c) 2017 Todd C. Miller <Todd.Miller@sudo.ws>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/* Only '*' is special. A value is matched only when the pattern names
   the '=' separator. Command-line --preserve-env names are literal. */
static int
bda_env_matches (const char *list, const char *entry, int literal)
{
  size_t name = strcspn (entry, "=");
  while (list && *list)
    {
      list += strspn (list, ", \t");
      const char *p = list;
      size_t len = strcspn (p, ", \t");
      list += len;
      if (literal)
        {
          if (len == name && !strncmp (p, entry, len)) return 1;
          continue;
        }
      const char *s = entry;
      while (p < list)
        {
          if (*p == '*')
            {
              while (p < list && *p == '*') p++;
              if (p == list) return 1;
              while (*s && *s != *p && s != entry + name) s++;
            }
          if (!*s || *s != *p) break;
          s++;
          p++;
        }
      if (p == list && (s == entry + name || !*s)) return 1;
    }
  return 0;
}
