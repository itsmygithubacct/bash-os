/* SPDX-License-Identifier: MIT */
/* dircolors.c — print a shell command that sets LS_COLORS.
 *
 * Written from the manual and from Debian's dircolors (coreutils 9.7):
 * which lines of a database count, when a terminal is included, and the
 * wording of the diagnostics.
 */

#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <fnmatch.h>
#include <sys/stat.h>

#include "loadables.h"
#include "gnu-quote.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"

extern char *dist_version;

/* The built-in database: the names and colours of the one in coreutils, so
   that LS_COLORS is the same. The comments and the layout are not. Its
   notice: Copyright (C) 1996-2025 Free Software Foundation, Inc. Copying and
   distribution of this file, with or without modification, are permitted
   provided the copyright notice and this notice are preserved. */
static const char dircolors_default[] =
  "# Terminals that show colours.\n"
  "COLORTERM ?*\n"
  "TERM Eterm\n"
  "TERM ansi\n"
  "TERM *color*\n"
  "TERM con[0-9]*x[0-9]*\n"
  "TERM cons25\n"
  "TERM console\n"
  "TERM cygwin\n"
  "TERM *direct*\n"
  "TERM dtterm\n"
  "TERM gnome\n"
  "TERM hurd\n"
  "TERM jfbterm\n"
  "TERM konsole\n"
  "TERM kterm\n"
  "TERM linux\n"
  "TERM linux-c\n"
  "TERM mlterm\n"
  "TERM putty\n"
  "TERM rxvt*\n"
  "TERM screen*\n"
  "TERM st\n"
  "TERM terminator\n"
  "TERM tmux*\n"
  "TERM vt100\n"
  "TERM vt220\n"
  "TERM xterm*\n"
  "# Kinds of file; the codes are those of the terminal, joined with ;.\n"
  "RESET 0\n"
  "DIR 01;34\n"
  "LINK 01;36\n"
  "MULTIHARDLINK 00\n"
  "FIFO 40;33\n"
  "SOCK 01;35\n"
  "DOOR 01;35\n"
  "BLK 40;33;01\n"
  "CHR 40;33;01\n"
  "ORPHAN 40;31;01\n"
  "MISSING 00\n"
  "SETUID 37;41\n"
  "SETGID 30;43\n"
  "CAPABILITY 00\n"
  "STICKY_OTHER_WRITABLE 30;42\n"
  "OTHER_WRITABLE 34;42\n"
  "STICKY 37;44\n"
  "EXEC 01;32\n"
  "# Archives and compressed files.\n"
  ".7z 01;31\n"
  ".ace 01;31\n"
  ".alz 01;31\n"
  ".apk 01;31\n"
  ".arc 01;31\n"
  ".arj 01;31\n"
  ".bz 01;31\n"
  ".bz2 01;31\n"
  ".cab 01;31\n"
  ".cpio 01;31\n"
  ".crate 01;31\n"
  ".deb 01;31\n"
  ".drpm 01;31\n"
  ".dwm 01;31\n"
  ".dz 01;31\n"
  ".ear 01;31\n"
  ".egg 01;31\n"
  ".esd 01;31\n"
  ".gz 01;31\n"
  ".jar 01;31\n"
  ".lha 01;31\n"
  ".lrz 01;31\n"
  ".lz 01;31\n"
  ".lz4 01;31\n"
  ".lzh 01;31\n"
  ".lzma 01;31\n"
  ".lzo 01;31\n"
  ".pyz 01;31\n"
  ".rar 01;31\n"
  ".rpm 01;31\n"
  ".rz 01;31\n"
  ".sar 01;31\n"
  ".swm 01;31\n"
  ".t7z 01;31\n"
  ".tar 01;31\n"
  ".taz 01;31\n"
  ".tbz 01;31\n"
  ".tbz2 01;31\n"
  ".tgz 01;31\n"
  ".tlz 01;31\n"
  ".txz 01;31\n"
  ".tz 01;31\n"
  ".tzo 01;31\n"
  ".tzst 01;31\n"
  ".udeb 01;31\n"
  ".war 01;31\n"
  ".whl 01;31\n"
  ".wim 01;31\n"
  ".xz 01;31\n"
  ".z 01;31\n"
  ".zip 01;31\n"
  ".zoo 01;31\n"
  ".zst 01;31\n"
  "# Pictures and video.\n"
  ".avif 01;35\n"
  ".jpg 01;35\n"
  ".jpeg 01;35\n"
  ".jxl 01;35\n"
  ".mjpg 01;35\n"
  ".mjpeg 01;35\n"
  ".gif 01;35\n"
  ".bmp 01;35\n"
  ".pbm 01;35\n"
  ".pgm 01;35\n"
  ".ppm 01;35\n"
  ".tga 01;35\n"
  ".xbm 01;35\n"
  ".xpm 01;35\n"
  ".tif 01;35\n"
  ".tiff 01;35\n"
  ".png 01;35\n"
  ".svg 01;35\n"
  ".svgz 01;35\n"
  ".mng 01;35\n"
  ".pcx 01;35\n"
  ".mov 01;35\n"
  ".mpg 01;35\n"
  ".mpeg 01;35\n"
  ".m2v 01;35\n"
  ".mkv 01;35\n"
  ".webm 01;35\n"
  ".webp 01;35\n"
  ".ogm 01;35\n"
  ".mp4 01;35\n"
  ".m4v 01;35\n"
  ".mp4v 01;35\n"
  ".vob 01;35\n"
  ".qt 01;35\n"
  ".nuv 01;35\n"
  ".wmv 01;35\n"
  ".asf 01;35\n"
  ".rm 01;35\n"
  ".rmvb 01;35\n"
  ".flc 01;35\n"
  ".avi 01;35\n"
  ".fli 01;35\n"
  ".flv 01;35\n"
  ".gl 01;35\n"
  ".dl 01;35\n"
  ".xcf 01;35\n"
  ".xwd 01;35\n"
  ".yuv 01;35\n"
  ".cgm 01;35\n"
  ".emf 01;35\n"
  ".ogv 01;35\n"
  ".ogx 01;35\n"
  "# Sound.\n"
  ".aac 00;36\n"
  ".au 00;36\n"
  ".flac 00;36\n"
  ".m4a 00;36\n"
  ".mid 00;36\n"
  ".midi 00;36\n"
  ".mka 00;36\n"
  ".mp3 00;36\n"
  ".mpc 00;36\n"
  ".ogg 00;36\n"
  ".ra 00;36\n"
  ".wav 00;36\n"
  ".oga 00;36\n"
  ".opus 00;36\n"
  ".spx 00;36\n"
  ".xspf 00;36\n"
  "# Backups and unfinished files.\n"
  "*~ 00;90\n"
  "*# 00;90\n"
  ".bak 00;90\n"
  ".crdownload 00;90\n"
  ".dpkg-dist 00;90\n"
  ".dpkg-new 00;90\n"
  ".dpkg-old 00;90\n"
  ".dpkg-tmp 00;90\n"
  ".old 00;90\n"
  ".orig 00;90\n"
  ".part 00;90\n"
  ".rej 00;90\n"
  ".rpmnew 00;90\n"
  ".rpmorig 00;90\n"
  ".rpmsave 00;90\n"
  ".swp 00;90\n"
  ".tmp 00;90\n"
  ".ucf-dist 00;90\n"
  ".ucf-new 00;90\n"
  ".ucf-old 00;90\n";

static const struct {
  const char *name;
  const char *code; /* NULL: recognized and ignored */
} dircolors_keys[] = {
  {"normal", "no"},
  {"file", "fi"},
  {"reset", "rs"},
  {"dir", "di"},
  {"link", "ln"},
  {"multihardlink", "mh"},
  {"fifo", "pi"},
  {"sock", "so"},
  {"door", "do"},
  {"blk", "bd"},
  {"chr", "cd"},
  {"orphan", "or"},
  {"missing", "mi"},
  {"setuid", "su"},
  {"setgid", "sg"},
  {"capability", "ca"},
  {"sticky_other_writable", "tw"},
  {"other_writable", "ow"},
  {"sticky", "st"},
  {"exec", "ex"},
  {"color", NULL},
  {"options", NULL},
  {"eightbit", NULL},
  {NULL, NULL}
};

static int
dircolors_append (char **buf, size_t *len, size_t *cap, const char *text)
{
  size_t n = strlen (text);
  if (*len + n + 1 > *cap)
    {
      size_t next = *cap ? *cap : 64;
      while (next < *len + n + 1)
        next *= 2;
      char *grown = realloc (*buf, next);
      if (!grown)
        return -1;
      *buf = grown;
      *cap = next;
    }
  memcpy (*buf + *len, text, n + 1);
  *len += n;
  return 0;
}

/* 1 known color, 0 known and ignored, -1 not a keyword. */
static int
dircolors_keyword (const char *key, const char **code)
{
  for (int i = 0; dircolors_keys[i].name; i++)
    if (!strcasecmp (key, dircolors_keys[i].name))
      {
        *code = dircolors_keys[i].code;
        return *code ? 1 : 0;
      }
  return -1;
}

/* Shell text is code=value:. Display text is one colored line per code. */
static int
dircolors_add_code (char **buf, size_t *len, size_t *cap,
                    const char *code, const char *value, int ls)
{
  if (ls)
    {
      if (dircolors_append (buf, len, cap, "\033[") < 0
          || dircolors_append (buf, len, cap, value) < 0
          || dircolors_append (buf, len, cap, "m") < 0
          || dircolors_append (buf, len, cap, code) < 0
          || dircolors_append (buf, len, cap, "\t") < 0
          || dircolors_append (buf, len, cap, value) < 0
          || dircolors_append (buf, len, cap, "\033[0m\n") < 0)
        return -1;
      return 0;
    }
  if (dircolors_append (buf, len, cap, code) < 0
      || dircolors_append (buf, len, cap, "=") < 0
      || dircolors_append (buf, len, cap, value) < 0
      || dircolors_append (buf, len, cap, ":") < 0)
    return -1;
  return 0;
}

/* Parse one database. On success *out is the LS_COLORS value (maybe empty). */
static int
dircolors_parse (FILE *fp, const char *name, char **out, int ls)
{
  char *line = NULL;
  size_t cap = 0;
  ssize_t nread;
  int lineno = 0;
  int clause = 0, matched = 0, saw_data = 0;
  char *buf = NULL;
  size_t len = 0, bcap = 0;

  while ((nread = getline (&line, &cap, fp)) != -1)
    {
      char *p, *key, *val;
      const char *code = NULL;
      int kind;

      lineno++;
      if (nread > 0 && line[nread - 1] == '\n')
        line[--nread] = '\0';
      if (nread > 0 && line[nread - 1] == '\r')
        line[--nread] = '\0';
      p = line;
      while (*p == ' ' || *p == '\t')
        p++;
      if (*p == '\0' || *p == '#')
        continue;
      key = p;
      while (*p && *p != ' ' && *p != '\t')
        p++;
      if (*p)
        {
          *p++ = '\0';
          while (*p == ' ' || *p == '\t')
            p++;
        }
      if (*p == '\0' || *p == '#')
        {
          fprintf (stderr, "dircolors: %s:%d: invalid line;  missing second token\n",
                   name, lineno);
          goto fail;
        }
      val = p;
      /* A hash starts a comment anywhere in the value. The key keeps its own. */
      {
        char *hash = strchr (val, '#');
        if (hash)
          *hash = '\0';
      }
      while (*val && (val[strlen (val) - 1] == ' ' || val[strlen (val) - 1] == '\t'))
        val[strlen (val) - 1] = '\0';
      if (*val == '\0')
        {
          fprintf (stderr, "dircolors: %s:%d: invalid line;  missing second token\n",
                   name, lineno);
          goto fail;
        }

      if (!strcasecmp (key, "TERM") || !strcasecmp (key, "COLORTERM"))
        {
          const char *env = getenv (!strcasecmp (key, "TERM") ? "TERM" : "COLORTERM");
          /* An unset name is the empty string: "*" matches it and "?*" does not. */
          int hit = fnmatch (val, env ? env : "", 0) == 0;
          if (!clause || saw_data)
            {
              clause = 1;
              matched = hit;
              saw_data = 0;
            }
          else if (hit)
            matched = 1;
          continue;
        }

      saw_data = clause ? 1 : saw_data;
      if (clause && !matched)
        continue;

      if (key[0] == '.' || key[0] == '*')
        {
          char *pattern = NULL;
          const char *use = key;
          if (key[0] != '*')
            {
              pattern = malloc (strlen (key) + 2);
              if (!pattern)
                goto fail;
              pattern[0] = '*';
              memcpy (pattern + 1, key, strlen (key) + 1);
              use = pattern;
            }
          if (dircolors_add_code (&buf, &len, &bcap, use, val, ls) < 0)
            {
              free (pattern);
              goto fail;
            }
          free (pattern);
          continue;
        }

      kind = dircolors_keyword (key, &code);
      if (kind == 0)
        continue;
      if (kind < 0)
        {
          /* Unknown words before the first TERM or COLORTERM are skipped.
             Inside a matching clause they are a hard error. */
          if (!clause)
            continue;
          fprintf (stderr, "dircolors: %s:%d: unrecognized keyword %s\n",
                   name, lineno, key);
          goto fail;
        }
      if (dircolors_add_code (&buf, &len, &bcap, code, val, ls) < 0)
        goto fail;
    }
  free (line);
  if (ferror (fp))
    {
      fprintf (stderr, "dircolors: %s: read error: %s\n", name, strerror (errno));
      free (buf);
      return -1;
    }
  if (!buf && dircolors_append (&buf, &len, &bcap, "") < 0)
    return -1;
  *out = buf;
  return 0;

fail:
  free (line);
  free (buf);
  return -1;
}

static void
dircolors_quote (const char *text)
{
  fputc ('\'', stdout);
  for (; *text; text++)
    {
      if (*text == '\'')
        fputs ("'\\''", stdout);
      else
        fputc (*text, stdout);
    }
  fputc ('\'', stdout);
}

static void
dircolors_emit (const char *value, int csh)
{
  if (csh)
    {
      fputs ("setenv LS_COLORS ", stdout);
      dircolors_quote (value);
      fputc ('\n', stdout);
    }
  else
    {
      fputs ("LS_COLORS=", stdout);
      dircolors_quote (value);
      fputs (";\nexport LS_COLORS\n", stdout);
    }
}

/* With no -b or -c, the shell name selects the syntax. csh and tcsh are
   the csh form; every other name is Bourne. An empty or unset SHELL is
   an error before the database is read. */
static int
dircolors_from_shell (int *csh)
{
  const char *shell = getenv ("SHELL");
  const char *base;

  if (!shell || !*shell)
    {
      fputs ("dircolors: no SHELL environment variable, and no shell type option given\n",
             stderr);
      return -1;
    }
  base = strrchr (shell, '/');
  base = base ? base + 1 : shell;
  *csh = !strcmp (base, "csh") || !strcmp (base, "tcsh");
  return 0;
}

static void
dircolors_show (const char *value, int csh, int ls)
{
  if (ls)
    fputs (value ? value : "", stdout);
  else
    dircolors_emit (value ? value : "", csh);
}

static int
dircolors_read (const char *path, int csh, int ls)
{
  FILE *fp;
  int close_fp = 1;
  char *value = NULL;
  struct stat st;

  if (!path)
    {
      char *copy = strdup (dircolors_default);
      if (!copy)
        {
          fprintf (stderr, "dircolors: read error: %s\n", strerror (errno));
          return 1;
        }
      fp = fmemopen (copy, strlen (copy), "r");
      if (!fp)
        {
          fprintf (stderr, "dircolors: read error: %s\n", strerror (errno));
          free (copy);
          return 1;
        }
      /* fmemopen keeps the buffer; free it only after the read. */
      if (dircolors_parse (fp, "dircolors", &value, ls) < 0)
        {
          fclose (fp);
          free (copy);
          return 1;
        }
      fclose (fp);
      free (copy);
      dircolors_show (value, csh, ls);
      free (value);
      return 0;
    }
  else if (!strcmp (path, "-"))
    {
      fp = stdin;
      close_fp = 0;
    }
  else
    {
      if (stat (path, &st) == 0 && S_ISDIR (st.st_mode))
        {
          fprintf (stderr, "dircolors: %s: read error: Is a directory\n", path);
          return 1;
        }
      fp = fopen (path, "r");
      if (!fp)
        {
          fprintf (stderr, "dircolors: %s: %s\n", path, strerror (errno));
          return 1;
        }
    }
  if (dircolors_parse (fp, path, &value, ls) < 0)
    {
      if (close_fp)
        fclose (fp);
      return 1;
    }
  if (close_fp)
    fclose (fp);
  dircolors_show (value, csh, ls);
  free (value);
  return 0;
}

/* Two spellings of one option share a kind, so a prefix of both is that
   option. A prefix of two kinds is ambiguous. None of them take =VALUE.
   Returns 1 for help, 2 for version, 0 when a flag was set, -1 when the
   word is not one option, -2 when the diagnostic is already printed. */
static int
dircolors_long (const char *word, int *database, int *lscolors,
                int *shell, int *csh)
{
  const char *body = word + 2;
  const char *eq = strchr (body, '=');
  size_t n = eq ? (size_t) (eq - body) : strlen (body);
  static const struct { const char *name; int kind; } names[] = {
    {"help", 1},
    {"version", 2},
    {"sh", 3},
    {"bourne-shell", 3},
    {"csh", 4},
    {"c-shell", 4},
    {"print-database", 5},
    {"print-ls-colors", 6},
    {NULL, 0}
  };
  int kind = 0, conflict = 0;

  if (n == 0)
    return -1;
  for (int i = 0; names[i].name; i++)
    {
      if (strncmp (names[i].name, body, n) != 0 || strlen (names[i].name) < n)
        continue;
      if (strlen (names[i].name) == n)
        {
          kind = names[i].kind;
          conflict = 0;
          break;
        }
      if (!kind)
        kind = names[i].kind;
      else if (kind != names[i].kind)
        conflict = 1;
    }
  if (!kind || conflict)
    return -1;
  if (eq)
    {
      bos_shim_bad_option (word, 0, "dircolors");
      return -2;
    }
  if (kind == 1)
    return 1;
  if (kind == 2)
    return 2;
  if (kind == 3)
    {
      *shell = 1;
      *csh = 0;
    }
  else if (kind == 4)
    {
      *shell = 1;
      *csh = 1;
    }
  else if (kind == 5)
    *database = 1;
  else
    *lscolors = 1;
  return 0;
}

int
dircolors_builtin (WORD_LIST *list)
{
  int database = 0, lscolors = 0, shell = 0, csh = 0, ended = 0, operands = 0;
  int posix = getenv ("POSIXLY_CORRECT") != NULL;
  const char *file = NULL;
  WORD_LIST *p;

  for (p = list; p; p = p->next)
    {
      const char *w = p->word->word;
      if (!ended && !strcmp (w, "--"))
        {
          ended = 1;
          continue;
        }
      if (!ended && w[0] == '-' && w[1] && !(posix && operands))
        {
          if (w[1] == '-')
            {
              int kind = dircolors_long (w, &database, &lscolors, &shell, &csh);
              if (kind == -2)
                return EXECUTION_FAILURE;
              if (kind < 0)
                {
                  bos_shim_bad_option (w, 0, "dircolors");
                  return EXECUTION_FAILURE;
                }
              if (kind == 1)
                {
                  if (!bos_gnu_help ("dircolors"))
                    {
                      puts ("Usage: dircolors [OPTION]... [FILE]");
                      puts ("Print a command that sets LS_COLORS for this terminal.");
                    }
                  return EXECUTION_SUCCESS;
                }
              if (kind == 2)
                {
                  printf ("dircolors (bash-os) %s\n", dist_version ? dist_version : "");
                  return EXECUTION_SUCCESS;
                }
            }
          else
            {
              for (const char *s = w + 1; *s; s++)
                {
                  if (*s == 'b')
                    {
                      shell = 1;
                      csh = 0;
                    }
                  else if (*s == 'c')
                    {
                      shell = 1;
                      csh = 1;
                    }
                  else if (*s == 'p')
                    database = 1;
                  else
                    {
                      bos_shim_bad_option (w, *s, "dircolors");
                      return EXECUTION_FAILURE;
                    }
                }
            }
          continue;
        }
      if (operands)
        {
          builtin_error ("extra operand %s", bos_q (w));
          bos_shim_try_help ("dircolors");
          return EXECUTION_FAILURE;
        }
      file = w;
      operands = 1;
    }

  if ((database || lscolors) && shell)
    {
      fputs ("dircolors: the options to output non shell syntax,\n"
             "and to select a shell syntax are mutually exclusive\n", stderr);
      bos_shim_try_help ("dircolors");
      return EXECUTION_FAILURE;
    }
  if (database && lscolors)
    {
      fputs ("dircolors: options --print-database and --print-ls-colors are mutually exclusive\n",
             stderr);
      bos_shim_try_help ("dircolors");
      return EXECUTION_FAILURE;
    }
  if (database && operands)
    {
      builtin_error ("extra operand %s", bos_q (file));
      fputs ("file operands cannot be combined with --print-database (-p)\n", stderr);
      bos_shim_try_help ("dircolors");
      return EXECUTION_FAILURE;
    }
  if (database)
    {
      fputs (dircolors_default, stdout);
      if (dircolors_default[strlen (dircolors_default) - 1] != '\n')
        fputc ('\n', stdout);
      return EXECUTION_SUCCESS;
    }
  if (!shell && !lscolors && dircolors_from_shell (&csh) < 0)
    return EXECUTION_FAILURE;
  return dircolors_read (file, csh, lscolors) == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
}

char *dircolors_doc[] = {
  "Print a command that sets LS_COLORS for the current terminal.",
  "",
  "With no FILE, a short built-in database is used. FILE of - reads",
  "the database from standard input. A TERM or COLORTERM line applies",
  "to the lines after it, until the next such line. Lines before the",
  "first of those apply on every terminal.",
  "-b writes a Bourne shell command, which is also the default.",
  "-c writes a csh command. -p writes the built-in database.",
  "--print-ls-colors writes one colored line for each selected code.",
  (char *) NULL
};

struct builtin dircolors_struct = {
  "dircolors",
  dircolors_builtin,
  BUILTIN_ENABLED,
  dircolors_doc,
  "dircolors [-b|-c|-p] [FILE]",
  0
};
