/* SPDX-License-Identifier: MIT */
/* tinfo.c — compiled terminfo reader for bash-os ncurses-input phase 1.
 *
 * Reads directory-tree compiled terminfo entries and exposes a tiny
 * tiget* shaped surface:
 *
 *   tinfo getstr CAP [TERM]
 *   tinfo getnum CAP [TERM]
 *   tinfo getflag CAP [TERM]
 *
 * Supported file formats:
 *   - legacy magic 0x011A, 16-bit number table
 *   - ncurses 6.1 magic 0x021E, 32-bit number table
 *   - ncurses extended-capability trailer for named booleans, numbers,
 *     and strings
 *
 * This loadable deliberately does not decode keys or manage ESC timing.
 * Phase 2's bashkgetch owns trie matching and must preserve the 50 ms
 * ESC grace / 400 ms CSI budget invariants from _bl_key.
 *
 * Source docs: research/bash-os/PROPOSAL_NCURSES_INPUT.md and
 * ncurses term(5).
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <ctype.h>
#include <sys/stat.h>

#include "loadables.h"
#include "terminfo-entry.h"
#include "terminfo-names.h"

#define BT_MAGIC_LEGACY 0x011a
#define BT_MAGIC_32BIT  0x021e
#define BT_ABSENT16     (-1)
#define BT_CANCEL16     (-2)
#define BT_MAX_FILE     (512 * 1024)

typedef struct {
  const unsigned char *data;
  size_t len;
  int magic;

  const unsigned char *bools;
  int nbools;
  const unsigned char *nums;
  int nnums;
  const unsigned char *stridx;
  int nstrs;
  const unsigned char *strtab;
  int strtab_len;

  const unsigned char *ext_bools;
  int next_bools;
  const unsigned char *ext_nums;
  int next_nums;
  const unsigned char *ext_stridx;
  int next_strs;
  const unsigned char *ext_nameidx;
  const unsigned char *ext_strtab;
  int ext_strtab_len;
  int ext_names_off;
} bt_entry;

static int
bt_u16 (const unsigned char *p)
{
  return (int) ((unsigned int) p[0] | ((unsigned int) p[1] << 8));
}

static int
bt_s16 (const unsigned char *p)
{
  uint16_t u = (uint16_t) bt_u16 (p);
  return (int) (int16_t) u;
}

static int32_t
bt_s32 (const unsigned char *p)
{
  uint32_t u = (uint32_t) p[0]
             | ((uint32_t) p[1] << 8)
             | ((uint32_t) p[2] << 16)
             | ((uint32_t) p[3] << 24);
  return (int32_t) u;
}

/* The place of the standard capability NAME, long or short, in one of the
   three tables: bool, num or str. -1 when it is not there. */
static int
bt_lookup_in (const struct ti_name *caps, int n, const char *name)
{
  for (int i = 0; i < n; i++)
    if ((caps[i].longname[0] == name[0] && strcmp (caps[i].longname, name) == 0)
        || (caps[i].name[0] == name[0] && strcmp (caps[i].name, name) == 0))
      return i;
  return -1;
}
#define bt_lookup(kind, name) \
  bt_lookup_in (bashos_ti_##kind##_names, (int) (sizeof bashos_ti_##kind##_names / sizeof *bashos_ti_##kind##_names), name)

static int
bt_is_dir (const char *path)
{
  struct stat st;
  return stat (path, &st) == 0 && S_ISDIR (st.st_mode);
}

static int
bt_read_file (const char *path, unsigned char **out, size_t *out_len)
{
  FILE *fp = fopen (path, "rb");
  if (!fp) return -1;
  if (fseek (fp, 0, SEEK_END) < 0)
    { fclose (fp); return -1; }
  long n = ftell (fp);
  if (n < 0 || n > BT_MAX_FILE)
    { fclose (fp); errno = EFBIG; return -1; }
  rewind (fp);
  unsigned char *buf = malloc ((size_t) n ? (size_t) n : 1);
  if (!buf) { fclose (fp); errno = ENOMEM; return -1; }
  size_t got = fread (buf, 1, (size_t) n, fp);
  int saved = ferror (fp) ? errno : 0;
  fclose (fp);
  if (got != (size_t) n)
    { free (buf); errno = saved ? saved : EIO; return -1; }
  *out = buf;
  *out_len = got;
  return 0;
}

static int
bt_try_path (const char *path, unsigned char **out, size_t *out_len)
{
  if (!path || !*path) return -1;
  return bt_read_file (path, out, out_len);
}

static int
bt_try_dir (const char *dir, const char *term, unsigned char **out, size_t *out_len)
{
  if (!dir || !*dir || !term || !*term) return -1;
  char path[1024];
  unsigned char c = (unsigned char) term[0];
  if (snprintf (path, sizeof path, "%s/%c/%s", dir, c, term) < (int) sizeof path
      && bt_read_file (path, out, out_len) == 0)
    return 0;
  if (snprintf (path, sizeof path, "%s/%02x/%s", dir, c, term) < (int) sizeof path
      && bt_read_file (path, out, out_len) == 0)
    return 0;
  return -1;
}

static int
bt_load_term (const char *term, unsigned char **out, size_t *out_len)
{
  const char *override = getenv ("BASHTINFO_PATH");
  if (override && *override)
    {
      if (bt_is_dir (override))
        {
          if (bt_try_dir (override, term, out, out_len) == 0) return 0;
        }
      else if (bt_try_path (override, out, out_len) == 0)
        return 0;
    }

  const char *terminfo = getenv ("TERMINFO");
  if (terminfo && *terminfo && bt_try_dir (terminfo, term, out, out_len) == 0)
    return 0;

  const char *dirs = getenv ("TERMINFO_DIRS");
  if (dirs && *dirs)
    {
      char *copy = strdup (dirs);
      if (copy)
        {
          char *save = NULL;
          for (char *d = strtok_r (copy, ":", &save); d; d = strtok_r (NULL, ":", &save))
            {
              if (*d == '\0') d = "/usr/share/terminfo";
              if (bt_try_dir (d, term, out, out_len) == 0)
                { free (copy); return 0; }
            }
          free (copy);
        }
    }

  static const char *common[] = {
    "/usr/share/terminfo", "/lib/terminfo", "/etc/terminfo",
    "/usr/lib/terminfo", "/boot/system/data/terminfo", NULL
  };
  for (int i = 0; common[i]; i++)
    if (bt_try_dir (common[i], term, out, out_len) == 0)
      return 0;
  return -1;
}

static int
bt_parse (const unsigned char *buf, size_t len, bt_entry *e)
{
  memset (e, 0, sizeof *e);
  if (len < 12) return -1;

  int magic = bt_u16 (buf);
  if (magic != BT_MAGIC_LEGACY && magic != BT_MAGIC_32BIT) return -1;
  int names = bt_s16 (buf + 2);
  int nbools = bt_s16 (buf + 4);
  int nnums = bt_s16 (buf + 6);
  int nstrs = bt_s16 (buf + 8);
  int strtab_len = bt_s16 (buf + 10);
  if (names < 0 || nbools < 0 || nnums < 0 || nstrs < 0 || strtab_len < 0)
    return -1;

  size_t off = 12;
  if (off + (size_t) names > len) return -1;
  off += (size_t) names;

  if (off + (size_t) nbools > len) return -1;
  e->bools = buf + off;
  e->nbools = nbools;
  off += (size_t) nbools;

  if (off & 1) off++;

  size_t num_size = (magic == BT_MAGIC_32BIT) ? 4 : 2;
  if (off + (size_t) nnums * num_size > len) return -1;
  e->nums = buf + off;
  e->nnums = nnums;
  off += (size_t) nnums * num_size;

  if (off + (size_t) nstrs * 2 > len) return -1;
  e->stridx = buf + off;
  e->nstrs = nstrs;
  off += (size_t) nstrs * 2;

  if (off + (size_t) strtab_len > len) return -1;
  e->strtab = buf + off;
  e->strtab_len = strtab_len;
  off += (size_t) strtab_len;

  if (off & 1) off++;

  e->data = buf;
  e->len = len;
  e->magic = magic;

  if (off + 10 <= len)
    {
      int xb = bt_s16 (buf + off + 0);
      int xn = bt_s16 (buf + off + 2);
      int xs = bt_s16 (buf + off + 4);
      int xt_items = bt_s16 (buf + off + 6);
      int xt_len = bt_s16 (buf + off + 8);
      if (xb >= 0 && xn >= 0 && xs >= 0 && xt_items >= xb + xn + xs && xt_len >= 0)
        {
          size_t p = off + 10;
          if (p + (size_t) xb > len) return 0;
          e->ext_bools = buf + p;
          e->next_bools = xb;
          p += (size_t) xb;
          if (p & 1) p++;

          if (p + (size_t) xn * num_size > len) return 0;
          e->ext_nums = buf + p;
          e->next_nums = xn;
          p += (size_t) xn * num_size;

          if (p + (size_t) xs * 2 > len) return 0;
          e->ext_stridx = buf + p;
          e->next_strs = xs;
          p += (size_t) xs * 2;

          /* String-value offsets are followed by one offset for every
             extended capability name, before the shared string table. */
          size_t name_count = (size_t) xb + xn + xs;
          if (p + name_count * 2 > len) return 0;
          e->ext_nameidx = buf + p;
          p += name_count * 2;

          if (p + (size_t) xt_len > len) return 0;
          e->ext_strtab = buf + p;
          e->ext_strtab_len = xt_len;
          e->ext_names_off = -1;

          /* Name offsets are relative to the names portion of the table.
             Absent/cancelled values have offsets but occupy no string bytes. */
          size_t names_base = 0;
          for (int i = 0; i < xs; i++)
            {
              int value_off = bt_s16 (e->ext_stridx + (size_t) i * 2);
              if (value_off == BT_ABSENT16 || value_off == BT_CANCEL16) continue;
              if (value_off < 0 || value_off >= xt_len) return 0;
              size_t q = (size_t) value_off;
              size_t n = strnlen ((const char *) e->ext_strtab + q,
                                  (size_t) xt_len - q);
              if (n == (size_t) xt_len - q) return 0;
              if (q + n + 1 > names_base) names_base = q + n + 1;
            }
          if (names_base < (size_t) xt_len)
            e->ext_names_off = (int) names_base;
        }
    }

  return 0;
}

static int
bt_get_num_at (const bt_entry *e, int idx, int ext, int32_t *out)
{
  const unsigned char *base = ext ? e->ext_nums : e->nums;
  int count = ext ? e->next_nums : e->nnums;
  if (idx < 0 || idx >= count || !base) return -1;
  int32_t v = (e->magic == BT_MAGIC_32BIT)
            ? bt_s32 (base + (size_t) idx * 4)
            : (int32_t) bt_s16 (base + (size_t) idx * 2);
  if (v == BT_ABSENT16 || v == BT_CANCEL16) return -1;
  *out = v;
  return 0;
}

static int
bt_get_str_at (const bt_entry *e, int idx, int ext, const char **out)
{
  const unsigned char *idxbase = ext ? e->ext_stridx : e->stridx;
  const unsigned char *strtab = ext ? e->ext_strtab : e->strtab;
  int count = ext ? e->next_strs : e->nstrs;
  int tablen = ext ? e->ext_strtab_len : e->strtab_len;
  if (idx < 0 || idx >= count || !idxbase || !strtab) return -1;
  int off = bt_s16 (idxbase + (size_t) idx * 2);
  if (off == BT_ABSENT16 || off == BT_CANCEL16 || off < 0 || off >= tablen)
    return -1;
  *out = (const char *) strtab + off;
  return 0;
}

static int
bt_ext_name_index (const bt_entry *e, const char *name, int kind)
{
  if (!e->ext_strtab || !e->ext_nameidx || e->ext_names_off < 0) return -1;
  int want_start = kind == 0 ? 0 : (kind == 1 ? e->next_bools : e->next_bools + e->next_nums);
  int want_count = kind == 0 ? e->next_bools : (kind == 1 ? e->next_nums : e->next_strs);
  size_t names_base = (size_t) e->ext_names_off;
  for (int i = 0; i < want_count; i++)
    {
      int name_off = bt_s16 (e->ext_nameidx + (size_t) (want_start + i) * 2);
      if (name_off < 0 || (size_t) name_off >= (size_t) e->ext_strtab_len - names_base)
        continue;
      size_t q = names_base + (size_t) name_off;
      const char *s = (const char *) e->ext_strtab + q;
      size_t n = strnlen (s, (size_t) e->ext_strtab_len - q);
      if (q + n < (size_t) e->ext_strtab_len && strcmp (s, name) == 0)
        return i;
    }
  return -1;
}

static int
bt_get_flag (const bt_entry *e, const char *name, int *out)
{
  int idx = bt_lookup (bool, name);
  if (idx >= 0)
    {
      if (idx >= e->nbools) return -1;
      int v = e->bools[idx];
      if (v == 0 || v == 1) { *out = v; return 0; }
      return -1;
    }
  idx = bt_ext_name_index (e, name, 0);
  if (idx >= 0 && idx < e->next_bools)
    {
      int v = e->ext_bools[idx];
      if (v == 0 || v == 1) { *out = v; return 0; }
    }
  return -1;
}

static int
bt_get_num (const bt_entry *e, const char *name, int32_t *out)
{
  int idx = bt_lookup (num, name);
  if (idx >= 0) return bt_get_num_at (e, idx, 0, out);
  idx = bt_ext_name_index (e, name, 1);
  if (idx >= 0) return bt_get_num_at (e, idx, 1, out);
  return -1;
}

static int
bt_get_str (const bt_entry *e, const char *name, const char **out)
{
  int idx = bt_lookup (str, name);
  if (idx >= 0) return bt_get_str_at (e, idx, 0, out);
  idx = bt_ext_name_index (e, name, 2);
  if (idx >= 0) return bt_get_str_at (e, idx, 1, out);
  return -1;
}

/* tput searches TERMINFO, ~/.terminfo, TERMINFO_DIRS (an empty element
   selects the system default), then the system directories. Each name tic wrote, including
   aliases after '|', is its own file under the first-character and
   two-digit hashed paths. BASHTINFO_PATH stays on the tinfo command. */
static int
bt_try_dir_list (const char *list, const char *term,
                 unsigned char **out, size_t *out_len)
{
  const char *p = list;

  if (!list) return -1;
  for (;;)
    {
      const char *colon = strchr (p, ':');
      size_t n = colon ? (size_t) (colon - p) : strlen (p);
      char dir[1024];
      const char *use;

      if (n == 0)
        use = "/usr/share/terminfo";
      else if (n < sizeof dir)
        {
          memcpy (dir, p, n);
          dir[n] = '\0';
          use = dir;
        }
      else
        use = NULL;
      if (use && bt_try_dir (use, term, out, out_len) == 0)
        return 0;
      if (!colon) break;
      p = colon + 1;
      if (*p == '\0')
        return bt_try_dir ("/usr/share/terminfo", term, out, out_len);
    }
  return -1;
}

static int
bt_load_tput_term (const char *term, unsigned char **out, size_t *out_len)
{
  const char *terminfo = getenv ("TERMINFO");
  const char *home;
  const char *dirs;
  static const char *common[] = {
    "/usr/share/terminfo", "/lib/terminfo", "/etc/terminfo",
    "/usr/lib/terminfo", "/boot/system/data/terminfo", NULL
  };

  if (terminfo && *terminfo && bt_try_dir (terminfo, term, out, out_len) == 0)
    return 0;

  home = getenv ("HOME");
  if (home && *home)
    {
      char path[1024];
      int n = snprintf (path, sizeof path, "%s/.terminfo", home);
      if (n > 0 && (size_t) n < sizeof path
          && bt_try_dir (path, term, out, out_len) == 0)
        return 0;
    }

  dirs = getenv ("TERMINFO_DIRS");
  if (dirs && *dirs && bt_try_dir_list (dirs, term, out, out_len) == 0)
    return 0;

  for (int i = 0; common[i]; i++)
    if (bt_try_dir (common[i], term, out, out_len) == 0)
      return 0;
  return -1;
}

/* The entry of the command that runs now, for its many questions. */
static struct { int on; char *term; unsigned char *data; size_t size; } bt_held;

/* Start with ON, then stop, to keep the entry that is looked up. */
void
bt_compiled_hold (int on)
{
  free (bt_held.term);
  free (bt_held.data);
  memset (&bt_held, 0, sizeof bt_held);
  bt_held.on = on;
}

/* Load TERM's entry into *E. *OWN: what to free after its use. */
static int
bt_open_term (const char *term, bt_entry *e, unsigned char **own)
{
  size_t size = 0;

  *own = NULL;
  if (!term || !*term || strchr (term, '/'))
    return -1;
  if (bt_held.term && !strcmp (bt_held.term, term))
    return bt_parse (bt_held.data, bt_held.size, e);
  if (bt_load_tput_term (term, own, &size) < 0)
    return -1;
  if (bt_parse (*own, size, e) < 0)
    {
      free (*own);
      *own = NULL;
      return -1;
    }
  if (bt_held.on)
    {
      bt_compiled_hold (1);
      bt_held.term = strdup (term);
      if (bt_held.term)
        {
          bt_held.data = *own;
          bt_held.size = size;
          *own = NULL;
        }
    }
  return 0;
}

/* 1 when CAP is a standard terminfo capability name (long or short),
   whether or not any entry defines it. */
int
bt_standard_cap (const char *cap)
{
  return cap && (bt_lookup (bool, cap) >= 0
                 || bt_lookup (num, cap) >= 0
                 || bt_lookup (str, cap) >= 0);
}

/* 1 when TERM's compiled entry has an extended name CAP, even a cancelled one. */
int
bt_compiled_names (const char *term, const char *cap)
{
  unsigned char *buf;
  bt_entry e;
  int found = 0;

  if (!cap || !*cap || bt_open_term (term, &e, &buf) < 0)
    return 0;
  for (int kind = 0; kind < 3 && !found; kind++)
    found = bt_ext_name_index (&e, cap, kind) >= 0;
  free (buf);
  return found;
}

/* 0 bool (*flag), 1 number (*num; -1 when absent), 2 string (*str malloc'd),
   4 entry loaded but the capability is absent, -1 no entry.
   *npc is 1 when the loaded entry sets npc. */
int
bt_compiled_lookup (const char *term, const char *cap,
                    int *flag, int32_t *num, char **str, int *npc)
{
  unsigned char *buf;
  bt_entry e;
  int v = 0;
  int32_t number = -1;
  const char *s;
  const unsigned char *base;
  int tablen;
  size_t off, nlen;

  if (npc) *npc = 0;
  if (str) *str = NULL;
  if (!cap || !*cap || bt_open_term (term, &e, &buf) < 0)
    return -1;
  if (npc && bt_get_flag (&e, "npc", &v) == 0 && v)
    *npc = 1;

  v = 0;
  if (bt_get_flag (&e, cap, &v) == 0)
    {
      free (buf);
      if (flag) *flag = v;
      return 0;
    }
  if (bt_get_num (&e, cap, &number) == 0 || bt_lookup (num, cap) >= 0)
    {
      free (buf);
      if (num) *num = number;
      return 1;
    }
  if (bt_get_str (&e, cap, &s) == 0)
    {
      char *copy;
      base = e.strtab;
      tablen = e.strtab_len;
      if (e.ext_strtab && s >= (const char *) e.ext_strtab
          && s < (const char *) e.ext_strtab + e.ext_strtab_len)
        {
          base = e.ext_strtab;
          tablen = e.ext_strtab_len;
        }
      off = (size_t) (s - (const char *) base);
      if (off >= (size_t) tablen)
        {
          free (buf);
          return 4;
        }
      nlen = strnlen (s, (size_t) tablen - off);
      if (nlen == (size_t) tablen - off)
        {
          free (buf);
          return 4;
        }
      copy = malloc (nlen + 1);
      if (!copy)
        {
          free (buf);
          return -1;
        }
      memcpy (copy, s, nlen + 1);
      free (buf);
      if (str) *str = copy;
      else free (copy);
      return 2;
    }
  free (buf);
  return 4;
}

/* The long name of TERM's compiled entry, as ncurses longname(3): the text
   after the last '|' of the names section, or the whole section when it has
   no '|'.  0 with *out malloc'd, -1 when no entry loads or the names
   section is malformed. */
int
bt_compiled_longname (const char *term, char **out)
{
  unsigned char *buf = NULL;
  size_t len = 0, nlen, start = 0, i;
  bt_entry e;
  int names;

  *out = NULL;
  if (!term || !*term || strchr (term, '/'))
    return -1;
  if (bt_load_tput_term (term, &buf, &len) < 0)
    return -1;
  if (bt_parse (buf, len, &e) < 0)
    {
      free (buf);
      return -1;
    }
  names = bt_s16 (buf + 2);
  nlen = strnlen ((const char *) buf + 12, (size_t) names);
  if (nlen == 0 || nlen == (size_t) names)
    {
      free (buf);
      return -1;
    }
  for (i = 0; i < nlen; i++)
    if (buf[12 + i] == '|')
      start = i + 1;
  *out = malloc (nlen - start + 1);
  if (!*out)
    {
      free (buf);
      return -1;
    }
  memcpy (*out, buf + 12 + start, nlen - start);
  (*out)[nlen - start] = '\0';
  free (buf);
  return 0;
}

static void
bt_emit_escaped (const char *s)
{
  for (const unsigned char *p = (const unsigned char *) s; *p; p++)
    {
      switch (*p)
        {
        case 033: fputs ("\\E", stdout); break;
        case '\n': fputs ("\\n", stdout); break;
        case '\r': fputs ("\\r", stdout); break;
        case '\t': fputs ("\\t", stdout); break;
        case '\\': fputs ("\\\\", stdout); break;
        default:
          if (*p < 0x20 || *p == 0x7f)
            printf ("\\x%02x", *p);
          else
            putchar (*p);
        }
    }
}

static int
bt_cmd (WORD_LIST *args)
{
  if (!args || !args->next)
    { builtin_error ("usage: tinfo getstr|getnum|getflag CAP [TERM]"); return EX_USAGE; }
  const char *verb = args->word->word;
  const char *cap = args->next->word->word;
  const char *term = (args->next->next && args->next->next->word)
                   ? args->next->next->word->word
                   : getenv ("TERM");
  if (!term || !*term) term = "xterm-256color";

  unsigned char *buf = NULL;
  size_t len = 0;
  if (bt_load_term (term, &buf, &len) < 0)
    { builtin_error ("tinfo: terminfo entry not found for %s", term); return EXECUTION_FAILURE; }

  bt_entry e;
  if (bt_parse (buf, len, &e) < 0)
    { free (buf); builtin_error ("tinfo: invalid terminfo entry"); return EXECUTION_FAILURE; }

  int rc = EXECUTION_SUCCESS;
  if (strcmp (verb, "getstr") == 0)
    {
      const char *s = NULL;
      if (bt_get_str (&e, cap, &s) == 0)
        { bt_emit_escaped (s); putchar ('\n'); }
      else
        rc = EXECUTION_FAILURE;
    }
  else if (strcmp (verb, "getnum") == 0)
    {
      int32_t v;
      if (bt_get_num (&e, cap, &v) == 0)
        printf ("%ld\n", (long) v);
      else
        rc = EXECUTION_FAILURE;
    }
  else if (strcmp (verb, "getflag") == 0)
    {
      int v;
      if (bt_get_flag (&e, cap, &v) == 0)
        printf ("%d\n", v);
      else
        rc = EXECUTION_FAILURE;
    }
  else
    {
      builtin_error ("tinfo: unknown verb: %s", verb);
      rc = EX_USAGE;
    }

  free (buf);
  return rc;
}

int
tinfo_builtin (WORD_LIST *list)
{
  if (list && list->next == 0)
    {
      const char *w = list->word->word;
      if (strcmp (w, "--help") == 0 || strcmp (w, "-h") == 0)
        { builtin_usage (); return EXECUTION_SUCCESS; }
      if (strcmp (w, "--version") == 0 || strcmp (w, "-V") == 0)
        { puts ("tinfo 0.1 (bash-loadable)"); return EXECUTION_SUCCESS; }
    }
  return bt_cmd (list);
}

char *tinfo_doc[] = {
  "Read compiled terminfo entries.",
  "",
  "    tinfo getstr CAP [TERM]     print string capability, escaped",
  "    tinfo getnum CAP [TERM]     print numeric capability",
  "    tinfo getflag CAP [TERM]    print 0 or 1 boolean capability",
  "",
  "TERM defaults to $TERM or xterm-256color. BASHTINFO_PATH may name a",
  "compiled terminfo file or a terminfo directory tree. TERMINFO and",
  "TERMINFO_DIRS are honored after BASHTINFO_PATH.",
  "",
  "Parses legacy 0x011A, ncurses 0x021E 32-bit-number entries, and",
  "the ncurses extended-capability trailer.",
  (char *)NULL
};

struct builtin tinfo_struct = {
  "tinfo",
  tinfo_builtin,
  BUILTIN_ENABLED,
  tinfo_doc,
  "tinfo getstr|getnum|getflag CAP [TERM]",
  0
};
