/* SPDX-License-Identifier: MIT */
/* tput.c - small terminfo-shaped capability builtin for bash-os.
 *
 * Curated ANSI/xterm names come from the built-in table. Operators can
 * add key=value sidecars. Before an unknown terminal is rejected, a
 * compiled terminfo entry is loaded from TERMINFO, ~/.terminfo,
 * TERMINFO_DIRS, or the system database, aliases included. A loaded
 * entry supplies its standard and extended capabilities. Mandatory
 * padding is applied from the output baud rate. init/reset use the compiled
 * terminal's initialization strings and restore terminal-driver settings.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <termios.h>
#include <sys/ttydefaults.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>

#include "loadables.h"
#include "env.h"
#include "hex.h"
#include "gnu-longopt.h"
#include "terminfo-expand.h"

#define BTP_MAX_SIDE_CAPS 96
#define BTP_MAX_NAME 64
#define BTP_MAX_VALUE 256
#define BTP_DEFAULT_DIR "/etc/bash-os/terminfo.d"
#define BTP_COMPAT_DIR "/etc/bash-os/terminfo"

static const char *terms[] = {
  "xterm-256color", "xterm", "screen-256color", "tmux-256color", "linux", "vt100", "dumb", NULL
};

static const char *caps[] = {
  "clear", "home", "cup", "cuu", "cud", "cuf", "cub", "el", "el1", "ed",
  "bold", "smso", "dim", "smul", "rmul", "rev", "blink", "invis", "sgr0",
  "sgr", "sitm", "ritm", "setaf", "setab", "civis", "cnorm", "smcup",
  "rmcup", "smkx", "rmkx", "smacs", "rmacs", "acsc", "sc", "rc",
  "hpa", "vpa", "ich", "dch", "dl", "il", "kf1", "kf2", "kf3", "kf4",
  "kf5", "kf6", "kf7", "kf8", "kf9", "kf10", "kf11", "kf12", "cols",
  "lines", "colors", "longname", "reset", "init",
  "am", "bw", "xenl", "bce", "km", "mir", "msgr", "xon", "ccc",
  "hc", "npc", "hs", NULL
};

typedef struct {
  char key[BTP_MAX_NAME];
  char val[BTP_MAX_VALUE];
} sidecap;

typedef struct {
  int loaded;
  int found;
  int ncap;
  char name[BTP_MAX_NAME];
  sidecap caps[BTP_MAX_SIDE_CAPS];
} sideterm;

static int
safe_term_name (const char *term)
{
  const unsigned char *p = (const unsigned char *) term;
  if (!term || !*term || strlen (term) >= BTP_MAX_NAME)
    return 0;
  for (; *p; p++)
    if (!(isalnum (*p) || *p == '-' || *p == '_' || *p == '.' || *p == '+'))
      return 0;
  return 1;
}

static char *
trim_ws (char *s)
{
  char *e;
  while (*s && isspace ((unsigned char) *s))
    s++;
  e = s + strlen (s);
  while (e > s && isspace ((unsigned char) e[-1]))
    *--e = '\0';
  return s;
}

static void
decode_escapes (const char *in, char *out, size_t outsz)
{
  size_t o = 0;
  while (*in && o + 1 < outsz)
    {
      if (*in == '\\')
        {
          int h1, h2;
          in++;
          if (!*in) break;
          switch (*in)
            {
            case 'E': case 'e': out[o++] = '\033'; in++; continue;
            case 'n': out[o++] = '\n'; in++; continue;
            case 'r': out[o++] = '\r'; in++; continue;
            case 't': out[o++] = '\t'; in++; continue;
            case 'b': out[o++] = '\b'; in++; continue;
            case 'f': out[o++] = '\f'; in++; continue;
            case '\\': out[o++] = '\\'; in++; continue;
            case 'x':
              h1 = bos_hex_value ((unsigned char) in[1]);
              h2 = bos_hex_value ((unsigned char) in[2]);
              if (h1 >= 0 && h2 >= 0)
                {
                  out[o++] = (char) ((h1 << 4) | h2);
                  in += 3;
                  continue;
                }
              break;
            }
        }
      out[o++] = *in++;
    }
  out[o] = '\0';
}

static const char *
side_dir_primary (void)
{
  return bos_env ("BASHTPUT_TERMINFO_DIR", BTP_DEFAULT_DIR);
}

static int
load_side_from_dir (sideterm *st, const char *dir, const char *term)
{
  char path[512], line[512];
  FILE *f;
  int saw_name = 0;
  snprintf (path, sizeof path, "%s/%s", dir, term);
  f = fopen (path, "r");
  if (!f)
    return 0;
  st->found = 1;
  snprintf (st->name, sizeof st->name, "%s", term);
  while (fgets (line, sizeof line, f))
    {
      char *s = trim_ws (line);
      char *eq, *key, *val;
      if (!*s || *s == '#')
        continue;
      eq = strchr (s, '=');
      if (!eq)
        continue;
      *eq = '\0';
      key = trim_ws (s);
      val = trim_ws (eq + 1);
      if (!safe_term_name (key))
        continue;
      if (!strcmp (key, "name"))
        {
          snprintf (st->name, sizeof st->name, "%s", val);
          saw_name = 1;
          continue;
        }
      if (st->ncap < BTP_MAX_SIDE_CAPS)
        {
          snprintf (st->caps[st->ncap].key, sizeof st->caps[st->ncap].key, "%s", key);
          decode_escapes (val, st->caps[st->ncap].val, sizeof st->caps[st->ncap].val);
          st->ncap++;
        }
    }
  fclose (f);
  if (!saw_name)
    snprintf (st->name, sizeof st->name, "%s", term);
  return 1;
}

static int
load_side_term (sideterm *st, const char *term)
{
  memset (st, 0, sizeof *st);
  st->loaded = 1;
  if (!safe_term_name (term))
    return 0;
  if (load_side_from_dir (st, side_dir_primary (), term))
    return 1;
  if (strcmp (side_dir_primary (), BTP_COMPAT_DIR) &&
      load_side_from_dir (st, BTP_COMPAT_DIR, term))
    return 1;
  return 0;
}

static const char *
side_lookup (const sideterm *st, const char *cap)
{
  int i;
  if (!st || !st->found || !cap)
    return NULL;
  for (i = 0; i < st->ncap; i++)
    if (!strcmp (st->caps[i].key, cap))
      return st->caps[i].val;
  return NULL;
}

static int
known_term (const char *term)
{
  int i;
  if (!term || !*term) return 1;
  for (i = 0; terms[i]; i++)
    if (!strcmp (term, terms[i])) return 1;
  return 0;
}

/* Curated boolean values, qualified against the same terminal profiles as
 * the string table.  Bit positions follow terms[].  A missing boolean is
 * false, not an unknown cap-code. */
static const struct {
  const char *code;
  const char *alias;
  unsigned int terminals;
} boolcaps[] = {
  { "am", "auto_right_margin", 0x7f },
  { "bw", "auto_left_margin", 0 },
  { "xenl", "eat_newline_glitch", 0x3f },
  { "bce", "back_color_erase", 0x13 },
  { "km", "has_meta_key", 0x0f },
  { "mir", "move_insert_mode", 0x1f },
  { "msgr", "move_standout_mode", 0x3f },
  { "xon", "xon_xoff", 0x30 },
  { "ccc", "can_change", 0x11 },
  { "hc", "hard_copy", 0 },
  { "npc", "no_pad_char", 0x03 },
  { "hs", "has_status_line", 0x08 }
};

static int
boolean_index (const char *cap)
{
  int i;
  for (i = 0; i < (int) (sizeof boolcaps / sizeof boolcaps[0]); i++)
    if (!strcmp (cap, boolcaps[i].code) || !strcmp (cap, boolcaps[i].alias))
      return i;
  return -1;
}

static int
known_cap (const char *cap)
{
  int i;
  if (!cap) return 0;
  if (boolean_index (cap) >= 0) return 1;
  for (i = 0; caps[i]; i++)
    if (!strcmp (cap, caps[i])) return 1;
  if (!strcmp (cap, "clear_screen") || !strcmp (cap, "cursor_home")
      || !strcmp (cap, "cursor_address") || !strcmp (cap, "cursor_up")
      || !strcmp (cap, "cursor_down") || !strcmp (cap, "cursor_right")
      || !strcmp (cap, "cursor_left") || !strcmp (cap, "clr_eol")
      || !strcmp (cap, "clr_bol") || !strcmp (cap, "clr_eos")
      || !strcmp (cap, "rmso") || !strcmp (cap, "enter_standout_mode")
      || !strcmp (cap, "exit_standout_mode") || !strcmp (cap, "enter_bold_mode")
      || !strcmp (cap, "enter_italics_mode") || !strcmp (cap, "exit_italics_mode")
      || !strcmp (cap, "save_cursor") || !strcmp (cap, "restore_cursor")
      || !strcmp (cap, "parm_ich") || !strcmp (cap, "parm_dch")
      || !strcmp (cap, "parm_delete_line") || !strcmp (cap, "parm_insert_line")
      || !strcmp (cap, "column_address") || !strcmp (cap, "row_address")
      || !strcmp (cap, "key_f1") || !strcmp (cap, "key_f2")
      || !strcmp (cap, "key_f3") || !strcmp (cap, "key_f4")
      || !strcmp (cap, "key_f5") || !strcmp (cap, "key_f6")
      || !strcmp (cap, "key_f7") || !strcmp (cap, "key_f8")
      || !strcmp (cap, "key_f9") || !strcmp (cap, "key_f10")
      || !strcmp (cap, "key_f11") || !strcmp (cap, "key_f12")
      || !strcmp (cap, "columns") || !strcmp (cap, "rows"))
    return 1;
  return 0;
}

static int
bind_or_print (const char *var, const char *s, int newline)
{
  if (var)
    {
      builtin_bind_variable ((char *) var, (char *) s, 0);
      return EXECUTION_SUCCESS;
    }
  fputs (s, stdout);
  if (newline) putchar ('\n');
  return EXECUTION_SUCCESS;
}

static int
side_expand (const char *tmpl, WORD_LIST *args, char *out, size_t outsz)
{
  int p[9] = {0};
  int i = 0, inc = 0;
  size_t o = 0;
  while (args && i < 9)
    {
      p[i++] = atoi (args->word->word);
      args = args->next;
    }
  for (i = 0; i < 9; i++)
    p[i] += inc;
  while (*tmpl && o + 1 < outsz)
    {
      if (*tmpl == '%' && tmpl[1])
        {
          tmpl++;
          if (*tmpl == 'i')
            {
              int j;
              inc = 1;
              for (j = 0; j < 9; j++)
                p[j]++;
              tmpl++;
              continue;
            }
          if (*tmpl == 'p' && tmpl[1] >= '1' && tmpl[1] <= '9')
            {
              int idx = tmpl[1] - '1';
              tmpl += 2;
              if (*tmpl == '%' && tmpl[1] == 'd')
                {
                  int n = snprintf (out + o, outsz - o, "%d", p[idx]);
                  if (n < 0) return -1;
                  o += (size_t) n;
                  if (o >= outsz) o = outsz - 1;
                  tmpl += 2;
                  continue;
                }
            }
          if (*tmpl == '%')
            {
              out[o++] = *tmpl++;
              continue;
            }
        }
      out[o++] = *tmpl++;
    }
  out[o] = '\0';
  return 0;
}

static int
emit_side_cap (const sideterm *st, const char *cap, WORD_LIST *args,
               const char *var)
{
  char buf[512];
  const char *tmpl = side_lookup (st, cap);
  if (!tmpl)
    return -1;
  if (side_expand (tmpl, args, buf, sizeof buf) < 0)
    return EX_USAGE;
  return bind_or_print (var, buf, 0);
}

/* Raw templates are observable CLI data when no arguments are supplied.
 * Keep profile-specific templates here rather than assuming ANSI defaults.
 * These strings describe the curated entries, not a compiled terminfo parser. */
static const char *
parameter_template (const char *cap, const char *term)
{
  int xterm = !strncmp (term, "xterm", 5);
  if (!strcmp (cap, "cup")) return "\033[%i%p1%d;%p2%dH";
  if (!strcmp (cap, "cuu")) return "\033[%p1%dA";
  if (!strcmp (cap, "cud")) return "\033[%p1%dB";
  if (!strcmp (cap, "cuf")) return "\033[%p1%dC";
  if (!strcmp (cap, "cub")) return "\033[%p1%dD";
  if (!strcmp (cap, "hpa")) return "\033[%i%p1%dG";
  if (!strcmp (cap, "vpa")) return "\033[%i%p1%dd";
  if (!strcmp (cap, "ich")) return "\033[%p1%d@";
  if (!strcmp (cap, "dch")) return "\033[%p1%dP";
  if (!strcmp (cap, "dl")) return "\033[%p1%dM";
  if (!strcmp (cap, "il")) return "\033[%p1%dL";
  if (!strcmp (cap, "setaf") || !strcmp (cap, "setab"))
    {
      int fg = !strcmp (cap, "setaf");
      if (!strcmp (term, "xterm") || !strcmp (term, "linux"))
        return fg ? "\033[3%p1%dm" : "\033[4%p1%dm";
      return fg
        ? "\033[%?%p1%{8}%<%t3%p1%d%e%p1%{16}%<%t9%p1%{8}%-%d%e38;5;%p1%d%;m"
        : "\033[%?%p1%{8}%<%t4%p1%d%e%p1%{16}%<%t10%p1%{8}%-%d%e48;5;%p1%d%;m";
    }
  if (!strcmp (cap, "sgr"))
    {
      if (xterm)
        return "%?%p9%t\033(0%e\033(B%;\033[0%?%p6%t;1%;%?%p5%t;2%;%?%p2%t;4%;%?%p1%p3%|%t;7%;%?%p4%t;5%;%?%p7%t;8%;m";
      if (!strcmp (term, "linux"))
        return "\033[0;10%?%p1%t;7%;%?%p2%t;4%;%?%p3%t;7%;%?%p4%t;5%;%?%p5%t;2%;%?%p6%t;1%;m%?%p9%t\016%e\017%;";
      if (!strcmp (term, "screen-256color"))
        return "\033[0%?%p6%t;1%;%?%p1%t;3%;%?%p2%t;4%;%?%p3%t;7%;%?%p4%t;5%;%?%p5%t;2%;m%?%p9%t\016%e\017%;";
      if (!strcmp (term, "vt100"))
        return "\033[0%?%p1%p6%|%t;1%;%?%p2%t;4%;%?%p1%p3%|%t;7%;%?%p4%t;5%;m%?%p9%t\016%e\017%;";
      return "\033[0%?%p6%t;1%;%?%p2%t;4%;%?%p1%p3%|%t;7%;%?%p4%t;5%;%?%p5%t;2%;%?%p7%t;8%;m%?%p9%t\016%e\017%;";
    }
  return NULL;
}

static const char *
parameter_code (const char *cap)
{
  static const char *aliases[][2] = {
    { "cursor_address", "cup" }, { "cursor_up", "cuu" },
    { "cursor_down", "cud" }, { "cursor_right", "cuf" },
    { "cursor_left", "cub" }, { "column_address", "hpa" },
    { "row_address", "vpa" }, { "parm_ich", "ich" },
    { "parm_dch", "dch" }, { "parm_delete_line", "dl" },
    { "parm_insert_line", "il" }
  };
  int i;
  for (i = 0; i < (int) (sizeof aliases / sizeof aliases[0]); i++)
    if (!strcmp (cap, aliases[i][0])) return aliases[i][1];
  return cap;
}

/* Compiled terminfo is resolved before the unknown-terminal return.
 * A loaded entry supplies standard and extended capabilities. Mandatory
 * $<N/> delays to a terminal become floor(ms * baud / 9000) pad bytes, or
 * a sleep when the entry sets npc. Non-mandatory $<N> delays are omitted,
 * except in clear: ncurses tput writes clear through clear_cmd's tputs(),
 * whose screenless wrapper applies every delay, '*' scaled by the lines.
 * init/reset have a separate compiled-entry path; environment-backed size
 * queries stay on the curated path. As in ncurses tput, a string given no
 * parameters is written unexpanded, and clear also writes the entry's E3. */
#define TP_MAX_OUT (512 * 1024)
/* The longest padding any capability in the ncurses terminfo database
   requests is 5000 ms. A longer delay is ignored, and one capability's
   padding is bounded by that total. */
#define TP_MAX_PAD_MS 5000L

extern int bt_compiled_lookup (const char *term, const char *cap,
                               int *flag, int32_t *num, char **str, int *npc);
extern int bt_standard_cap (const char *cap);
extern int bt_compiled_names (const char *term, const char *cap);
extern void bt_compiled_hold (int on);
extern int bt_compiled_longname (const char *term, char **out);

static int
tp_leave_curated (const char *cap)
{
  return !strcmp (cap, "init") || !strcmp (cap, "reset")
      || !strcmp (cap, "cols") || !strcmp (cap, "columns")
      || !strcmp (cap, "lines") || !strcmp (cap, "rows");
}

/* ncurses tput sets up the terminal on the first of stderr, stdout and
   stdin that is a terminal, so $(tput cols) still sees the window. */
static int
tp_size_fd (void)
{
  if (isatty (STDERR_FILENO)) return STDERR_FILENO;
  if (isatty (STDOUT_FILENO)) return STDOUT_FILENO;
  if (isatty (STDIN_FILENO)) return STDIN_FILENO;
  return -1;
}

static int
tp_baud (int fd)
{
  struct termios tio;
  speed_t speed;

  if (tcgetattr (fd, &tio) < 0)
    return 0;
  speed = cfgetospeed (&tio);
  switch (speed)
    {
    case B0: return 0;
    case B50: return 50;
    case B75: return 75;
    case B110: return 110;
    case B134: return 134;
    case B150: return 150;
    case B200: return 200;
    case B300: return 300;
    case B600: return 600;
    case B1200: return 1200;
    case B1800: return 1800;
    case B2400: return 2400;
    case B4800: return 4800;
    case B9600: return 9600;
    case B19200: return 19200;
    case B38400: return 38400;
#ifdef B57600
    case B57600: return 57600;
#endif
#ifdef B115200
    case B115200: return 115200;
#endif
#ifdef B230400
    case B230400: return 230400;
#endif
    default: return 0;
    }
}

struct tp_out {
  char *data;
  size_t len;
  size_t cap;
  long pad_ms;      /* padding already applied for this capability */
  int pad_all;      /* clear: non-mandatory delays apply too */
  long affcnt;      /* lines affected, for proportional '*' delays; -1: none */
  FILE *to;         /* where delays flush to; NULL: stdout */
};

static int
tp_out_add (struct tp_out *o, const void *bytes, size_t n)
{
  size_t want;
  char *grown;

  if (n > TP_MAX_OUT || o->len > TP_MAX_OUT - n)
    return -1;
  want = o->len + n + 1;
  if (want > o->cap)
    {
      size_t cap = o->cap ? o->cap : 64;
      while (cap < want)
        {
          if (cap > TP_MAX_OUT / 2) { cap = want; break; }
          cap *= 2;
        }
      grown = realloc (o->data, cap);
      if (!grown) return -1;
      o->data = grown;
      o->cap = cap;
    }
  if (n && bytes)
    memcpy (o->data + o->len, bytes, n);
  o->len += n;
  o->data[o->len] = '\0';
  return 0;
}

/* Pad bytes need an output speed and a sleep needs a terminal, so neither
   applies when stdout is not a terminal. */
static int
tp_out_pad (struct tp_out *o, const char *var, int npc, long ms)
{
  long nuls;
  int baud;

  if (ms > TP_MAX_PAD_MS)
    return 0;
  if (ms > TP_MAX_PAD_MS - o->pad_ms)
    ms = TP_MAX_PAD_MS - o->pad_ms;
  if (var || ms <= 0)
    return 0;
  o->pad_ms += ms;
  if (npc)
    {
      struct timespec ts;
      FILE *to = o->to ? o->to : stdout;
      if (!isatty (fileno (to)))
        return 0;
      if (o->len)
        {
          fwrite (o->data, 1, o->len, to);
          o->len = 0;
          if (o->data) o->data[0] = '\0';
        }
      fflush (to);
      ts.tv_sec = ms / 1000;
      ts.tv_nsec = (ms % 1000) * 1000000L;
      nanosleep (&ts, NULL);
      return 0;
    }
  baud = tp_baud (o->to ? fileno (o->to) : STDOUT_FILENO);
  nuls = (ms * (long) baud) / 9000L;
  while (nuls-- > 0)
    if (tp_out_add (o, "", 1) < 0)
      return -1;
  return 0;
}

/* Add TMPL to the output, with the delays in it. */
static int
tp_add_string (const char *tmpl, const char *var, int npc, struct tp_out *o)
{
  while (*tmpl)
    {
      if (tmpl[0] == '$' && tmpl[1] == '<')
        {
          /* ncurses tputs: digits, then '.' and decimals, then any '*' and
             '/' flags; the byte after them (normally '>') is consumed. The
             delay is whole milliseconds; parsing stops growing it past the
             bound. */
          const char *p = tmpl + 2;
          long ms = 0, tenth = 0;
          int mandatory = 0, proportional = 0;
          if ((!(*p >= '0' && *p <= '9') && *p != '.') || !strchr (p, '>'))
            {
              if (tp_out_add (o, "$<", 2) < 0) return -1;
              tmpl = p;
              continue;
            }
          for (; *p >= '0' && *p <= '9'; p++)
            if (ms <= TP_MAX_PAD_MS)
              ms = ms * 10 + (*p - '0');
          if (*p == '.')
            {
              p++;
              if (*p >= '0' && *p <= '9')
                tenth = *p++ - '0';
              for (; *p >= '0' && *p <= '9'; p++)
                ;
            }
          for (; *p == '*' || *p == '/'; p++)
            if (*p == '/')
              mandatory = 1;
            else
              proportional = 1;
          tmpl = p + 1;
          /* ncurses counts tenths of a millisecond and multiplies them by
             the affected lines for '*'; only clear passes more than one. */
          if (proportional && o->affcnt < 0)
            ms = 0;
          else if (proportional && o->affcnt > 1 && ms <= TP_MAX_PAD_MS)
            ms = ((ms * 10 + tenth) * o->affcnt) / 10;
          if ((mandatory || o->pad_all) && tp_out_pad (o, var, npc, ms) < 0)
            return -1;
          continue;
        }
      if (tp_out_add (o, tmpl, 1) < 0) return -1;
      tmpl++;
    }
  return 0;
}

static int tp_verbose;

/* 1: TERM has a compiled entry. 2: for a terminal that prints on paper. 0: for
   no terminal in particular (gn); 3: so it says, but it can move the cursor and
   clear the screen all the same, which is enough for tput. -1: none. */
int
bashos_term_known (const char *term)
{
  int generic = 0, paper = 0;

  if (!safe_term_name (term) || bt_compiled_lookup (term, "gn", &generic, NULL, NULL, NULL) < 0)
    return -1;
  if (generic != 1)
    return bt_compiled_lookup (term, "hc", &paper, NULL, NULL, NULL) == 0 && paper == 1 ? 2 : 1;
#define TP_HAS(cap) (bt_compiled_lookup (term, cap, NULL, NULL, NULL, NULL) == 2)
  return (TP_HAS ("cup") || (TP_HAS ("cud1") && TP_HAS ("home"))) && TP_HAS ("clear") ? 3 : 0;
#undef TP_HAS
}

static void
tp_warn_parameters (const char *cap, int given, int needed)
{
  if (tp_verbose && (given != needed || !given))
    {
      fflush (stdout);
      fprintf (stderr, "tput: %s parameters for \"%s\"\n", needed < given ? "extra" : "missing", cap);
    }
}

/* The capability CAP of TERM's compiled entry, with the words after it. *USED:
   how many of them are its parameters. -1: no compiled entry. Otherwise a tput
   status. */
static int
emit_compiled (const char *term, const char *cap, WORD_LIST *args, const char *var,
               int no_scrollback, int clear_command, int *used)
{
  int flag = 0, npc = 0, kind, clear;
  int32_t num = 0;
  char *str = NULL;
  struct tp_out out;
  int rc;

  if (used)
    *used = 0;
  if (!safe_term_name (term))
    return -1;
  clear = !strcmp (cap, "clear") || !strcmp (cap, "clear_screen") || !strcmp (cap, "cl");
  kind = *cap ? bt_compiled_lookup (term, cap, &flag, &num, &str, &npc)
         : bashos_term_known (term) < 0 ? -1 : 4;
  if (kind < 0)
    return -1;
  if (clear_command && kind != 2)
    return 1;
  if (kind == 4)
    {
      /* A real capability the entry lacks is absent (1), not unknown
         (a4-095). ncurses has a program for clear, with its own status. */
      if (bt_standard_cap (cap) || bt_compiled_names (term, cap))
        return clear ? 2 : 1;
      fflush (stdout);
      fprintf (stderr, "tput: unknown terminfo capability '%s'\n", cap);
      return 4;
    }
  if (kind == 0)
    return flag ? 0 : 1;
  if (kind == 1)
    {
      char text[32];
      snprintf (text, sizeof text, "%d", (int) num);
      return bind_or_print (var, text, var ? 0 : 1);
    }
  if (!str)
    return -1;
  if (args && !clear)
    {
      int count = 0, given = 0, needed = 0;
      const char **words;
      char *text;
      for (WORD_LIST *w = args; w; w = w->next)
        count++;
      words = xmalloc (count * sizeof *words);
      count = 0;
      for (WORD_LIST *w = args; w; w = w->next)
        words[count++] = w->word->word;
      text = ti_expand_words (cap, str, words, count, &given, &needed);
      free (words);
      free (str);
      str = text ? text : strdup ("");
      if (!str)
        return 2;
      if (given != needed)
        tp_warn_parameters (cap, given, needed);
      if (used)
        *used = given;
    }
  else if (!clear)
    tp_warn_parameters (cap, 0, 1);
  memset (&out, 0, sizeof out);
  if (clear)
    {
      struct winsize ws;
      int32_t lines = 0;
      out.pad_all = 1;
      int sfd = tp_size_fd ();
      if (sfd >= 0 && ioctl (sfd, TIOCGWINSZ, &ws) == 0 && ws.ws_row)
        out.affcnt = ws.ws_row;
      else if (bt_compiled_lookup (term, "lines", NULL, &lines, NULL, NULL) == 1
               && lines > 0 && lines < 65536)
        out.affcnt = lines;
      else
        out.affcnt = 1;
    }
  rc = tp_add_string (str, var, npc, &out);
  free (str);
  if (rc == 0 && !no_scrollback && clear)
    {
      char *e3 = NULL;
      if (bt_compiled_lookup (term, "E3", NULL, NULL, &e3, NULL) == 2 && e3)
        rc = tp_add_string (e3, var, npc, &out);
      free (e3);
    }
  if (rc < 0)
    {
      free (out.data);
      return 2;
    }
  if (var)
    rc = bind_or_print (var, out.data ? out.data : "", 0);
  else if (out.len && fwrite (out.data, 1, out.len, stdout) != out.len)
    rc = 2;
  else
    rc = 0;
  free (out.data);
  return rc;
}

/* Say why TERM cannot be used, if it cannot, as the library of ncurses does. */
int
bashos_term_refused (const char *term)
{
  int state = bashos_term_known (term);

  if (state != 1)
    {
      fflush (stdout);
      fprintf (stderr, "'%s': %s.\n", term, state < 0 ? "unknown terminal type"
               : !state ? "I need something more specific"
               : state == 2 ? "I can't handle hardcopy terminals" : "terminal is not really generic");
    }
  return state != 1;
}

/* Used by clear when both commands are built into the same shell. */
int
bt_clear_compiled (const char *term, int no_scrollback)
{
  if (bashos_term_known (term) >= 0 && bashos_term_refused (term))
    return 1;
  return emit_compiled (term, "clear", NULL, NULL, no_scrollback, 1, NULL);
}

/* ncurses reset replaces a special character only when it is disabled, and
 * keeps one that is already set. init restores only erase, intr, and kill.
 * init's erase is key_backspace when the entry sets os, otherwise CERASE. */
static int
tp_cc_disabled (cc_t val)
{
#ifdef _POSIX_VDISABLE
  if (_POSIX_VDISABLE != -1 && val == (cc_t) _POSIX_VDISABLE)
    return 1;
#endif
  return (int) val <= 0;
}

static void
tp_set_if_disabled (struct termios *tio, int idx, unsigned char dft)
{
  if (idx < 0 || idx >= NCCS)
    return;
  if (tp_cc_disabled (tio->c_cc[idx]))
    tio->c_cc[idx] = dft;
}

static int
tp_default_erase (const char *term)
{
  int flag = 0, npc = 0, kind;
  int32_t num = 0;
  char *str = NULL;
  int erase = CERASE;

  kind = bt_compiled_lookup (term, "os", &flag, &num, &str, &npc);
  free (str);
  str = NULL;
  if (kind == 0 && flag)
    {
      kind = bt_compiled_lookup (term, "kbs", &flag, &num, &str, &npc);
      if (kind == 2 && str && str[0] != '\0' && str[1] == '\0')
        erase = (unsigned char) str[0];
      free (str);
    }
  return erase;
}

static int
tp_tty_fd (int *owned)
{
  struct termios tio;
  int fds[3] = { STDERR_FILENO, STDOUT_FILENO, STDIN_FILENO };
  int i;

  *owned = 0;
  for (i = 0; i < 3; i++)
    if (tcgetattr (fds[i], &tio) == 0)
      return fds[i];
  int fd = open ("/dev/tty", O_RDWR | O_CLOEXEC);
  if (fd >= 0)
    {
      if (tcgetattr (fd, &tio) == 0)
        { *owned = 1; return fd; }
      int saved = errno;
      close (fd);
      errno = saved;
    }
  return -1;
}

/* Usual modes for a terminal in an unknown state. */
static void
tp_modes_reset (struct termios *mode, int fd)
{
  struct termios tio = *mode;
  /* Restore cooked input/output while preserving the configured baud.
     A real modem keeps CLOCAL; PTYs have no modem-control interface. */
  tio.c_iflag &= ~(IGNBRK | PARMRK | INPCK | ISTRIP | INLCR | IGNCR |
                   IUCLC | IXANY | IXOFF);
  tio.c_iflag |= BRKINT | IGNPAR | ICRNL | IXON | IMAXBEL;
  tio.c_oflag &= ~(OLCUC | OCRNL | ONOCR | ONLRET | OFILL | OFDEL |
                   NLDLY | CRDLY | TABDLY | BSDLY | VTDLY | FFDLY);
  tio.c_oflag |= OPOST | ONLCR;
  tio.c_cflag &= ~(CSIZE | CSTOPB | PARENB | PARODD);
  int modem;
  if (ioctl (fd, TIOCMGET, &modem) < 0) tio.c_cflag &= ~CLOCAL;
  tio.c_cflag |= CS8 | CREAD;
  tio.c_lflag &= ~(ECHONL | NOFLSH | TOSTOP | ECHOPRT | XCASE);
  tio.c_lflag |= ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE;
#ifdef VDISCARD
  tp_set_if_disabled (&tio, VDISCARD, CDISCARD);
#endif
  tp_set_if_disabled (&tio, VEOF, CEOF);
  tp_set_if_disabled (&tio, VERASE, CERASE);
  tp_set_if_disabled (&tio, VINTR, CINTR);
  tp_set_if_disabled (&tio, VKILL, CKILL);
#ifdef VLNEXT
  tp_set_if_disabled (&tio, VLNEXT, CLNEXT);
#endif
  tp_set_if_disabled (&tio, VQUIT, CQUIT);
#ifdef VREPRINT
  tp_set_if_disabled (&tio, VREPRINT, CREPRINT);
#endif
#ifdef VSTART
  tp_set_if_disabled (&tio, VSTART, CSTART);
#endif
#ifdef VSTOP
  tp_set_if_disabled (&tio, VSTOP, CSTOP);
#endif
#ifdef VSUSP
  tp_set_if_disabled (&tio, VSUSP, CSUSP);
#endif
#ifdef VWERASE
  tp_set_if_disabled (&tio, VWERASE, CWERASE);
#endif
  *mode = tio;
}

/* The keys and the newline and echo conversions that TERM wants. */
static void
tp_modes_init (struct termios *mode, const char *term, int keys)
{
  struct termios tio = *mode;
  if (keys)
    {
      if (VERASE >= 0 && VERASE < NCCS && tp_cc_disabled (tio.c_cc[VERASE]))
        tio.c_cc[VERASE] = (cc_t) tp_default_erase (term);
      tp_set_if_disabled (&tio, VINTR, CINTR);
      tp_set_if_disabled (&tio, VKILL, CKILL);
    }
  /* init also applies the terminal's basic newline/echo conversions. */
  tio.c_iflag |= ICRNL;
  tio.c_oflag |= ONLCR;
  tio.c_lflag |= ECHO | ECHOE | ECHOK;
  char *newline = NULL;
  if (bt_compiled_lookup (term, "nel", NULL, NULL, &newline, NULL) == 2 &&
      newline && newline[0] == '\n' && newline[1] == '\0')
    { tio.c_iflag &= ~ICRNL; tio.c_oflag &= ~ONLCR; }
  free (newline);
  *mode = tio;
}

/* Set FD up for the strings of the terminal, which was in the mode BEFORE: its
   driver passes them on as they are, except for what it did before. */
int
bashos_term_plain (int fd, const struct termios *before)
{
  struct termios plain = *before;

  plain.c_oflag &= TAB3 | ONLCR | OCRNL | ONLRET;
  return plain.c_oflag ? tcsetattr (fd, TCSADRAIN, &plain) : 0;
}

/* The value of the variable NAME as ncurses reads it: a whole positive number
   in any base, at most 512; else 0. */
static int
tp_env_size (const char *name)
{
  const char *value = getenv (name);
  char *end;
  long n;

  if (!value)
    return 0;
  errno = 0;
  n = strtol (value, &end, 0);
  return end == value || *end || errno || n <= 0 ? 0 : n > 512 ? 512 : (int) n;
}

/* The size of the terminal FD of the type TERM: what the driver says, with
   USE_ENV then LINES and COLUMNS, else what the entry says, else 24 by 80.
   With SET a driver that knows neither rows nor columns is told. */
void
bashos_term_size (int fd, const char *term, int use_env, int set, int *rows, int *columns)
{
  struct winsize w;
  int known = fd >= 0 && ioctl (fd, TIOCGWINSZ, &w) == 0;
  int value[2] = { known ? w.ws_row : 0, known ? w.ws_col : 0 };

  for (int i = 0; i < 2; i++)
    {
      int given = use_env ? tp_env_size (i ? "COLUMNS" : "LINES") : 0;
      int32_t number = 0;
      if (given)
        value[i] = given;
      if (value[i] <= 0
          && bt_compiled_lookup (term, i ? "cols" : "lines", NULL, &number, NULL, NULL) == 1
          && number > 0 && number < 65536)
        value[i] = number;
      if (value[i] <= 0)
        value[i] = i ? 80 : 24;
    }
  if (known && set && !w.ws_row && !w.ws_col)
    {
      w.ws_row = (unsigned short) value[0];
      w.ws_col = (unsigned short) value[1];
      ioctl (fd, TIOCSWINSZ, &w);
    }
  else if (known && set && w.ws_row && w.ws_col)
    {
      value[0] = w.ws_row;
      value[1] = w.ws_col;
    }
  *rows = value[0];
  *columns = value[1];
}

/* The init/reset path uses terminfo data, not a generic clear-screen string.
   String-only -V queries do not change terminal modes or require a tty. */
static int
tp_init_string (struct tp_out *out, const char *s, const char *var, int npc,
                int count, int first, int second)
{
  if (!s) return 0;
  if (!count)
    return tp_add_string (s, var, npc, out);
  struct ti_value given[TI_PARAMS] = { { NULL, first }, { NULL, second } };
  char *text = ti_expand (s, given);
  int rc = text ? tp_add_string (text, var, npc, out) : -1;
  free (text);
  return rc;
}

static int
tp_init_file (struct tp_out *out, const char *path)
{
  if (!path || !*path) return 0;
  int fd = open (path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat (fd, &st) < 0)
    { int saved = errno; close (fd); errno = saved; return -1; }
  if (!S_ISREG (st.st_mode) || st.st_size < 0 || st.st_size > TP_MAX_OUT)
    { close (fd); errno = EFBIG; return -1; }
  char buf[4096];
  int rc = 0;
  for (;;)
    {
      ssize_t n = read (fd, buf, sizeof buf);
      if (n < 0 && errno == EINTR) continue;
      if (n < 0) { rc = -1; break; }
      if (!n) break;
      if (tp_out_add (out, buf, (size_t) n) < 0)
        { errno = EFBIG; rc = -1; break; }
    }
  int saved = errno;
  close (fd);
  errno = saved;
  return rc;
}

enum { TP_IS1, TP_IS2, TP_IS3, TP_RS1, TP_RS2, TP_RS3, TP_IF, TP_RF, TP_IP, TP_MGC, TP_SMLR,
       TP_SMLP, TP_SMRP, TP_SML, TP_SMR, TP_CUF, TP_CR, TP_TBC, TP_HTS, TP_NSTR };

static const char *const tp_init_names[TP_NSTR] = {"is1","is2","is3","rs1","rs2","rs3",
  "if","rf","iprog","mgc","smglr","smglp","smgrp","smgl","smgr",
  "cuf","cr","tbc","hts"};

/* The strings that set up a terminal of so many columns. BADFILE gets the
   name of a file that cannot be read; the rest is added nevertheless. */
static int
tp_init_build (struct tp_out *out, char **strings, int reset, const char *var,
               int npc, int columns, int32_t tabs, const char **badfile, int *problem)
{
#define TP_INIT_ADD(s,n,a,b) do { \
  if (tp_init_string (out,(s),var,npc,(n),(a),(b)) < 0) \
    return 2; \
} while (0)
  TP_INIT_ADD (reset && strings[TP_RS1] ? strings[TP_RS1] : strings[TP_IS1],0,0,0);
  TP_INIT_ADD (reset && strings[TP_RS2] ? strings[TP_RS2] : strings[TP_IS2],0,0,0);
  if (strings[TP_MGC]) TP_INIT_ADD (strings[TP_MGC],0,0,0);
  else if (strings[TP_SMLR]) TP_INIT_ADD (strings[TP_SMLR],2,0,columns-1);
  else if (strings[TP_SMLP] && strings[TP_SMRP])
    { TP_INIT_ADD (strings[TP_SMLP],1,0,0); TP_INIT_ADD (strings[TP_SMRP],1,columns-1,0); }
  else if (strings[TP_SML] && strings[TP_SMR])
    {
      TP_INIT_ADD (strings[TP_CR] ? strings[TP_CR] : "\r",0,0,0);
      TP_INIT_ADD (strings[TP_SML],0,0,0);
      if (strings[TP_CUF]) TP_INIT_ADD (strings[TP_CUF],1,columns-1,0);
      else for (int col = 1; col < columns; ++col)
        if (tp_out_add (out," ",1) < 0) return 2;
      TP_INIT_ADD (strings[TP_SMR],0,0,0);
      TP_INIT_ADD (strings[TP_CR] ? strings[TP_CR] : "\r",0,0,0);
    }
  /* An entry declaring eight-column hardware tabs needs no programming,
     matching tput's init_tabs contract. Other valid intervals are explicit. */
  if (tabs >= 0 && tabs != 8 && strings[TP_TBC] && strings[TP_HTS])
    {
      TP_INIT_ADD (strings[TP_CR] ? strings[TP_CR] : "\r",0,0,0);
      TP_INIT_ADD (strings[TP_TBC],0,0,0);
      if (tabs > 1)
        {
          for (int col = tabs; col < columns; col += tabs)
            {
              for (int i = 0; i < tabs; ++i)
                if (tp_out_add (out," ",1) < 0) return 2;
              TP_INIT_ADD (strings[TP_HTS],0,0,0);
            }
          TP_INIT_ADD (strings[TP_CR] ? strings[TP_CR] : "\r",0,0,0);
        }
    }
  const char *file = reset && strings[TP_RF] ? strings[TP_RF] : strings[TP_IF];
  if (tp_init_file (out, file) < 0)
    { *problem = errno; *badfile = file; }
  TP_INIT_ADD (reset && strings[TP_RS3] ? strings[TP_RS3] : strings[TP_IS3],0,0,0);
#undef TP_INIT_ADD
  return 0;
}

/* Say that FILE, with strings for the terminal, cannot be read. A tput status. */
static int
tp_bad_file (const char *name, const char *file, int problem)
{
  fflush (stdout);
  fprintf (stderr, "%s: %s: %s\n", name, file, strerror (problem));
  return 4 + problem;
}

static int
tp_initialize (const char *term, int reset, const char *var, int explicit_term)
{
  char *strings[TP_NSTR] = {0};
  int fd = -1, owned = 0, rc = 0, npc = 0, modes_changed = 0;
  int rows, columns, problem = 0;
  int32_t tabs = -1;
  struct tp_out out = {0};
  struct termios before, final_modes;
  const char *badfile = NULL;

  if (!var)
    {
      fd = tp_tty_fd (&owned);
      if (fd < 0 || tcgetattr (fd, &before) < 0)
        {
          int saved = errno;
          fprintf (stderr, "tput: terminal attributes: %s\n\n", strerror (saved));
          if (owned) close (fd);
          return 4 + saved;
        }
    }
  if (!safe_term_name (term) ||
      bt_compiled_lookup (term, "is1", NULL, NULL, &strings[TP_IS1], &npc) < 0)
    {
      fprintf (stderr, "tput: unknown terminal \"%s\"\n", term);
      rc = 3;
      goto done;
    }
  for (int i = 1; i < TP_NSTR; ++i)
    bt_compiled_lookup (term, tp_init_names[i], NULL, NULL, &strings[i], NULL);
  /* Executing arbitrary init_prog shell commands is a separate capability;
     report it instead of silently claiming that initialization succeeded. */
  if (strings[TP_IP] && *strings[TP_IP])
    { builtin_error ("init_prog is unsupported"); rc = 2; goto done; }
  bt_compiled_lookup (term, "it", NULL, &tabs, NULL, NULL);
  bashos_term_size (fd, term, !explicit_term, !var, &rows, &columns);
  if (!var)
    {
      final_modes = before;
      modes_changed = 1;
      if (reset)
        {
          tp_modes_reset (&final_modes, fd);
          if (tcsetattr (fd, TCSADRAIN, &final_modes) < 0)
            { rc = 4 + errno; goto done; }
        }
      tp_modes_init (&final_modes, term, !reset);
      if (bashos_term_plain (fd, &before) < 0)
        { rc = 4 + errno; goto done; }
    }
  out.pad_all = 1;
  out.affcnt = -1;
  rc = tp_init_build (&out, strings, reset, var, npc, columns, tabs, &badfile, &problem);
  if (rc) goto done;
  /* The rest is done without the file. */
  if (var) rc = bind_or_print (var, out.data ? out.data : "", 0);
  else if ((out.len && fwrite (out.data,1,out.len,stdout) != out.len) || fflush (stdout) == EOF)
    rc = 2;
  if (!rc && modes_changed && tcsetattr (fd, TCSADRAIN, &final_modes) < 0)
    rc = 4 + errno;
  if (!rc && badfile)
    {
      rc = tp_bad_file ("tput", badfile, problem);
      modes_changed = 0;
    }
done:
  if (rc && modes_changed) (void) tcsetattr (fd, TCSADRAIN, &before);
  if (owned) close (fd);
  for (int i = 0; i < TP_NSTR; ++i) free (strings[i]);
  free (out.data);
  return rc;
}

/* For tset, reset and tabs. */

int
bashos_term_tty (int *owned)
{
  return tp_tty_fd (owned);
}

/* With RESET usual modes, else what TERM wants. */
void
bashos_term_modes (struct termios *mode, const char *term, int reset)
{
  if (reset)
    {
      int owned = 0, fd = tp_tty_fd (&owned);
      tp_modes_reset (mode, fd);
      if (owned) close (fd);
    }
  else
    tp_modes_init (mode, term, 1);
}

/* Send the strings that set up TERM to stderr for the program NAME. *SENT:
   there were any. Not 0: a tput status. */
int
bashos_term_init (const char *name, const char *term, int reset, int columns, int *sent)
{
  char *strings[TP_NSTR] = {0};
  struct tp_out out = {0};
  const char *badfile = NULL;
  int npc = 0, problem = 0, rc;
  int32_t tabs = -1;

  *sent = 0;
  if (!safe_term_name (term) ||
      bt_compiled_lookup (term, "is1", NULL, NULL, &strings[TP_IS1], &npc) < 0)
    return -1;
  for (int i = 1; i < TP_NSTR; ++i)
    bt_compiled_lookup (term, tp_init_names[i], NULL, NULL, &strings[i], NULL);
  bt_compiled_lookup (term, "it", NULL, &tabs, NULL, NULL);
  out.to = stderr;
  out.pad_all = 1;
  out.affcnt = -1;
  rc = tp_init_build (&out, strings, reset, NULL, npc, columns, tabs, &badfile, &problem);
  if (out.len)
    fwrite (out.data, 1, out.len, stderr);
  fflush (stderr);
  *sent = out.len || out.pad_ms;
  if (!rc && badfile)
    rc = tp_bad_file (name, badfile, problem);
  for (int i = 0; i < TP_NSTR; ++i) free (strings[i]);
  free (out.data);
  return rc;
}

/* Write TEXT to TO with the delays in it, all of them. */
int
bashos_term_put (const char *term, const char *text, FILE *to)
{
  struct tp_out out = { .to = to, .pad_all = 1, .affcnt = 1 };
  int npc = 0;
  int rc;

  bt_compiled_lookup (term, "npc", &npc, NULL, NULL, NULL);
  rc = tp_add_string (text, NULL, npc == 1, &out);
  if (out.len && fwrite (out.data, 1, out.len, to) != out.len)
    rc = -1;
  free (out.data);
  return rc;
}

extern char *tput_doc[];   /* forward decl */

static int
emit_cap (const char *cap, WORD_LIST *args, const char *var, const char *term, int explicit_term, int no_scrollback)
{
  char buf[128];
  const char *tmpl;
  int n, r, c, bi;
  sideterm st;

  memset (&st, 0, sizeof st);
  if (!term || !*term)
    {
      builtin_error ("No value for $TERM and no -T specified");
      return 2;
    }
  if (!strcmp (cap, "init") || !strcmp (cap, "reset"))
    return tp_initialize (term, !strcmp (cap, "reset"), var, explicit_term);
  /* longname is not a capability: ncurses prints the long name from the
     entry's names section, so every compiled entry has one. */
  if (!strcmp (cap, "longname") && safe_term_name (term))
    {
      char *ln = NULL;
      if (bashos_term_known (term) == 0)
        {
          fprintf (stderr, "tput: unknown terminal \"%s\"\n", term);
          return 3;
        }
      if (bt_compiled_longname (term, &ln) == 0)
        {
          r = bind_or_print (var, ln, 0);
          free (ln);
          return r;
        }
    }
  if (!tp_leave_curated (cap))
    {
      int crc = emit_compiled (term, cap, args, var, no_scrollback, 0, NULL);
      if (crc >= 0)
        return crc;
    }
  if (!known_term (term) && !load_side_term (&st, term) &&
      !(tp_leave_curated (cap) && safe_term_name (term) &&
        bt_compiled_lookup (term, "cols", NULL, NULL, NULL, NULL) >= 0))
    {
      fprintf (stderr, "tput: unknown terminal \"%s\"\n", term ? term : "");
      return 3;
    }
  if (st.found)
    {
      int rc = emit_side_cap (&st, cap, args, var);
      if (rc >= 0)
        return rc;
    }
  if (!known_cap (cap))
    {
      if (bt_standard_cap (cap))
        return 1;
      fprintf (stderr, "tput: unknown terminfo capability '%s'\n", cap);
      return 4;
    }
  bi = boolean_index (cap);
  if (bi >= 0)
    {
      for (n = 0; terms[n]; n++)
        if (!strcmp (term, terms[n]))
          return (boolcaps[bi].terminals & (1U << n)) ? 0 : 1;
      return 1;
    }
  if (!strcmp (term, "dumb") && strcmp (cap, "cols") && strcmp (cap, "columns")
      && strcmp (cap, "lines") && strcmp (cap, "rows")
      && strcmp (cap, "colors") && strcmp (cap, "longname"))
    {
      if (!strcmp (cap, "clear") || !strcmp (cap, "clear_screen"))
        { builtin_error ("terminal has no clear capability"); return 2; }
      return 1;
    }
  cap = parameter_code (cap);
  /* VT100 has cursor motion, but no ANSI color or editing extensions. */
  if (!strcmp (term, "vt100") &&
      (!strcmp (cap, "setaf") || !strcmp (cap, "setab") ||
       !strcmp (cap, "hpa") || !strcmp (cap, "vpa") ||
       !strcmp (cap, "ich") || !strcmp (cap, "dch") ||
       !strcmp (cap, "dl") || !strcmp (cap, "il")))
    return 1;
  /* String capabilities these entries do not define, so print nothing and
     exit 1 as ncurses does (a4-134). */
  {
    static const char *const absent[][2] = {
      { "linux", "smcup" }, { "linux", "rmcup" }, { "linux", "sitm" },
      { "linux", "ritm" }, { "linux", "smkx" }, { "linux", "rmkx" },
      { "vt100", "smcup" }, { "vt100", "rmcup" }, { "vt100", "civis" },
      { "vt100", "cnorm" }, { "vt100", "sitm" }, { "vt100", "ritm" },
      { "vt100", "dim" }, { "vt100", "kf12" },
      { "screen-256color", "sitm" }, { "screen-256color", "ritm" },
    };
    static const char *const longname[][2] = {
      { "enter_ca_mode", "smcup" }, { "exit_ca_mode", "rmcup" },
      { "enter_italics_mode", "sitm" }, { "exit_italics_mode", "ritm" },
      { "keypad_xmit", "smkx" }, { "keypad_local", "rmkx" },
      { "cursor_invisible", "civis" }, { "cursor_normal", "cnorm" },
      { "enter_dim_mode", "dim" }, { "key_f12", "kf12" },
    };
    const char *sc = cap;
    size_t k;
    for (k = 0; k < sizeof longname / sizeof longname[0]; k++)
      if (!strcmp (cap, longname[k][0]))
        sc = longname[k][1];
    for (k = 0; k < sizeof absent / sizeof absent[0]; k++)
      if (!strcmp (term, absent[k][0]) && !strcmp (sc, absent[k][1]))
        return 1;
  }
  tmpl = parameter_template (cap, term);
  if (!args && tmpl)
    return bind_or_print (var, tmpl, 0);

  if (!strcmp (cap, "clear") || !strcmp (cap, "clear_screen"))
    {
      if (!strncmp (term, "xterm", 5))
        return bind_or_print (var, no_scrollback ? "\033[H\033[2J" : "\033[H\033[2J\033[3J", 0);
      return bind_or_print (var, !no_scrollback && (!strcmp (term, "linux") || !strcmp (term, "tmux-256color"))
                            ? "\033[H\033[J\033[3J" : "\033[H\033[J", 0);
    }
  if (!strcmp (cap, "home") || !strcmp (cap, "cursor_home"))
    return bind_or_print (var, "\033[H", 0);
  if (!strcmp (cap, "cup") || !strcmp (cap, "cursor_address"))
    {
      r = atoi (args->word->word);
      c = args->next ? atoi (args->next->word->word) : 0;
      snprintf (buf, sizeof buf, "\033[%d;%dH", r + 1, c + 1);
      return bind_or_print (var, buf, 0);
    }
  if (!strcmp (cap, "cuu") || !strcmp (cap, "cursor_up"))
    { n = args ? atoi (args->word->word) : 1; snprintf (buf, sizeof buf, "\033[%dA", n); return bind_or_print (var, buf, 0); }
  if (!strcmp (cap, "cud") || !strcmp (cap, "cursor_down"))
    { n = args ? atoi (args->word->word) : 1; snprintf (buf, sizeof buf, "\033[%dB", n); return bind_or_print (var, buf, 0); }
  if (!strcmp (cap, "cuf") || !strcmp (cap, "cursor_right"))
    { n = args ? atoi (args->word->word) : 1; snprintf (buf, sizeof buf, "\033[%dC", n); return bind_or_print (var, buf, 0); }
  if (!strcmp (cap, "cub") || !strcmp (cap, "cursor_left"))
    { n = args ? atoi (args->word->word) : 1; snprintf (buf, sizeof buf, "\033[%dD", n); return bind_or_print (var, buf, 0); }
  if (!strcmp (cap, "el") || !strcmp (cap, "clr_eol"))
    return bind_or_print (var, "\033[K", 0);
  if (!strcmp (cap, "el1") || !strcmp (cap, "clr_bol"))
    return bind_or_print (var, "\033[1K", 0);
  if (!strcmp (cap, "ed") || !strcmp (cap, "clr_eos"))
    return bind_or_print (var, "\033[J", 0);
  if (!strcmp (cap, "bold"))
    return bind_or_print (var, "\033[1m", 0);
  if (!strcmp (cap, "smso") || !strcmp (cap, "enter_standout_mode"))
    return bind_or_print (var, !strcmp (term, "screen-256color") ? "\033[3m" : "\033[7m", 0);
  if (!strcmp (cap, "enter_bold_mode"))
    return bind_or_print (var, "\033[1m", 0);
  if (!strcmp (cap, "dim"))
    return bind_or_print (var, "\033[2m", 0);
  if (!strcmp (cap, "sitm") || !strcmp (cap, "enter_italics_mode"))
    return bind_or_print (var, "\033[3m", 0);
  if (!strcmp (cap, "ritm") || !strcmp (cap, "exit_italics_mode"))
    return bind_or_print (var, "\033[23m", 0);
  if (!strcmp (cap, "smul"))
    return bind_or_print (var, "\033[4m", 0);
  if (!strcmp (cap, "rmul"))
    return bind_or_print (var, "\033[24m", 0);
  if (!strcmp (cap, "rev"))
    return bind_or_print (var, "\033[7m", 0);
  if (!strcmp (cap, "blink"))
    return bind_or_print (var, "\033[5m", 0);
  if (!strcmp (cap, "invis"))
    return bind_or_print (var, "\033[8m", 0);
  if (!strcmp (cap, "sgr0"))
    return bind_or_print (var, !strncmp (term, "xterm", 5) ? "\033(B\033[m" : "\033[m\017", 0);
  if (!strcmp (cap, "rmso") || !strcmp (cap, "exit_standout_mode"))
    return bind_or_print (var, !strcmp (term, "screen-256color") ? "\033[23m" :
                         !strcmp (term, "vt100") ? "\033[m" : "\033[27m", 0);
  if (!strcmp (cap, "sgr"))
    {
      int p[9] = {0};
      int i = 0, off = 0;
      while (args && i < 9)
        {
          p[i++] = atoi (args->word->word) ? 1 : 0;
          args = args->next;
        }
      if (!strncmp (term, "xterm", 5))
        off += snprintf (buf + off, sizeof buf - (size_t) off, "\033(%c", p[8] ? '0' : 'B');
      off += snprintf (buf + off, sizeof buf - (size_t) off, "\033[0");
      if (!strcmp (term, "linux"))
        {
          off += snprintf (buf + off, sizeof buf - (size_t) off, ";10");
          if (p[0]) off += snprintf (buf + off, sizeof buf - (size_t) off, ";7");
          if (p[1]) off += snprintf (buf + off, sizeof buf - (size_t) off, ";4");
          if (p[2]) off += snprintf (buf + off, sizeof buf - (size_t) off, ";7");
          if (p[3]) off += snprintf (buf + off, sizeof buf - (size_t) off, ";5");
          if (p[4]) off += snprintf (buf + off, sizeof buf - (size_t) off, ";2");
          if (p[5]) off += snprintf (buf + off, sizeof buf - (size_t) off, ";1");
        }
      else
        {
          int vt = !strcmp (term, "vt100");
          int screen = !strcmp (term, "screen-256color");
          int xt = !strncmp (term, "xterm", 5);
          if (p[5] || (vt && p[0])) off += snprintf (buf + off, sizeof buf - (size_t) off, ";1");
          if (xt && p[4]) off += snprintf (buf + off, sizeof buf - (size_t) off, ";2");
          if (screen && p[0]) off += snprintf (buf + off, sizeof buf - (size_t) off, ";3");
          if (p[1]) off += snprintf (buf + off, sizeof buf - (size_t) off, ";4");
          if (p[2] || (!screen && p[0])) off += snprintf (buf + off, sizeof buf - (size_t) off, ";7");
          if (p[3]) off += snprintf (buf + off, sizeof buf - (size_t) off, ";5");
          if (!xt && !vt && p[4]) off += snprintf (buf + off, sizeof buf - (size_t) off, ";2");
          if (!vt && !screen && p[6]) off += snprintf (buf + off, sizeof buf - (size_t) off, ";8");
        }
      snprintf (buf + off, sizeof buf - (size_t) off, "m%s",
                !strncmp (term, "xterm", 5) ? "" : p[8] ? "\016" : "\017");
      return bind_or_print (var, buf, 0);
    }
  if (!strcmp (cap, "civis"))
    return bind_or_print (var, "\033[?25l", 0);
  if (!strcmp (cap, "cnorm"))
    return bind_or_print (var, "\033[?25h", 0);
  if (!strcmp (cap, "smcup"))
    return bind_or_print (var, "\033[?1049h", 0);
  if (!strcmp (cap, "rmcup"))
    return bind_or_print (var, "\033[?1049l", 0);
  if (!strcmp (cap, "smkx"))
    return bind_or_print (var, "\033[?1h\033=", 0);
  if (!strcmp (cap, "rmkx"))
    return bind_or_print (var, "\033[?1l\033>", 0);
  if (!strcmp (cap, "smacs"))
    return bind_or_print (var, "\033(0", 0);
  if (!strcmp (cap, "rmacs"))
    return bind_or_print (var, "\033(B", 0);
  if (!strcmp (cap, "acsc"))
    return bind_or_print (var, "``aaffggjjkkllmmnnooppqqrrssttuuvvwwxxyyzz{{||}}~~", 0);
  if (!strcmp (cap, "sc") || !strcmp (cap, "save_cursor"))
    return bind_or_print (var, "\0337", 0);
  if (!strcmp (cap, "rc") || !strcmp (cap, "restore_cursor"))
    return bind_or_print (var, "\0338", 0);
  if (!strcmp (cap, "hpa") || !strcmp (cap, "column_address"))
    {
      if (!args) { builtin_error ("%s needs COL", cap); return EX_USAGE; }
      c = atoi (args->word->word);
      snprintf (buf, sizeof buf, "\033[%dG", c + 1);
      return bind_or_print (var, buf, 0);
    }
  if (!strcmp (cap, "vpa") || !strcmp (cap, "row_address"))
    {
      if (!args) { builtin_error ("%s needs ROW", cap); return EX_USAGE; }
      r = atoi (args->word->word);
      snprintf (buf, sizeof buf, "\033[%dd", r + 1);
      return bind_or_print (var, buf, 0);
    }
  if (!strcmp (cap, "ich") || !strcmp (cap, "parm_ich"))
    { n = args ? atoi (args->word->word) : 1; snprintf (buf, sizeof buf, "\033[%d@", n); return bind_or_print (var, buf, 0); }
  if (!strcmp (cap, "dch") || !strcmp (cap, "parm_dch"))
    { n = args ? atoi (args->word->word) : 1; snprintf (buf, sizeof buf, "\033[%dP", n); return bind_or_print (var, buf, 0); }
  if (!strcmp (cap, "dl") || !strcmp (cap, "parm_delete_line"))
    { n = args ? atoi (args->word->word) : 1; snprintf (buf, sizeof buf, "\033[%dM", n); return bind_or_print (var, buf, 0); }
  if (!strcmp (cap, "il") || !strcmp (cap, "parm_insert_line"))
    { n = args ? atoi (args->word->word) : 1; snprintf (buf, sizeof buf, "\033[%dL", n); return bind_or_print (var, buf, 0); }
  if (!strncmp (cap, "kf", 2) || !strncmp (cap, "key_f", 5))
    {
      const char *num = !strncmp (cap, "kf", 2) ? cap + 2 : cap + 5;
      n = atoi (num);
      switch (n)
        {
        case 1: return bind_or_print (var, "\033OP", 0);
        case 2: return bind_or_print (var, "\033OQ", 0);
        case 3: return bind_or_print (var, "\033OR", 0);
        case 4: return bind_or_print (var, "\033OS", 0);
        case 5: return bind_or_print (var, "\033[15~", 0);
        case 6: return bind_or_print (var, "\033[17~", 0);
        case 7: return bind_or_print (var, "\033[18~", 0);
        case 8: return bind_or_print (var, "\033[19~", 0);
        case 9: return bind_or_print (var, "\033[20~", 0);
        case 10: return bind_or_print (var, "\033[21~", 0);
        case 11: return bind_or_print (var, "\033[23~", 0);
        case 12: return bind_or_print (var, "\033[24~", 0);
        }
    }
  if (!strcmp (cap, "setaf") || !strcmp (cap, "setab"))
    {
      int fg = !strcmp (cap, "setaf");
      if (!args) { builtin_error ("%s needs COLOR", cap); return EX_USAGE; }
      n = atoi (args->word->word);
      if (n < 0 || n > 255) { builtin_error ("%s color must be 0..255", cap); return EX_USAGE; }
      if (!strcmp (term, "xterm") || !strcmp (term, "linux"))
        snprintf (buf, sizeof buf, "\033[%d%dm", fg ? 3 : 4, n);
      else if (n < 8) snprintf (buf, sizeof buf, "\033[%dm", (fg ? 30 : 40) + n);
      else if (n < 16) snprintf (buf, sizeof buf, "\033[%dm", (fg ? 90 : 100) + n - 8);
      else snprintf (buf, sizeof buf, "\033[%d;5;%dm", fg ? 38 : 48, n);
      return bind_or_print (var, buf, 0);
    }
  if (!strcmp (cap, "cols") || !strcmp (cap, "columns") ||
      !strcmp (cap, "lines") || !strcmp (cap, "rows"))
    {
      int columns = !strcmp (cap, "cols") || !strcmp (cap, "columns");
      struct winsize ws;
      int value = explicit_term ? 0 : tp_env_size (columns ? "COLUMNS" : "LINES");

      if (value)
        {
          snprintf (buf, sizeof buf, "%d", value);
          return bind_or_print (var, buf, 1);
        }
      /* As ncurses tput: LINES and COLUMNS override the window unless -T
         is given (use_env(FALSE), use_tioctl(TRUE)); either way the window
         size of the terminal comes next, and the database only off a
         terminal.  Read the window on every query so a resize is visible.
         A zero dimension means the driver has no value for it. */
      int sfd = tp_size_fd ();
      if (sfd >= 0 && ioctl (sfd, TIOCGWINSZ, &ws) == 0 &&
          (columns ? ws.ws_col : ws.ws_row))
        {
          snprintf (buf, sizeof buf, "%u", (unsigned int) (columns ? ws.ws_col : ws.ws_row));
          return bind_or_print (var, buf, 1);
        }
      /* Off a terminal, ncurses tput -T TYPE prints the entry's own value,
         -1 when it has none (linux has neither, dumb no lines); without -T
         it falls back to 80x24. */
      int32_t num;
      if (bt_compiled_lookup (term, columns ? "cols" : "lines", NULL, &num, NULL, NULL) == 1
          && (num > 0 || explicit_term))
        {
          snprintf (buf, sizeof buf, "%d", (int) num);
          return bind_or_print (var, buf, 1);
        }
      if (explicit_term && (!strcmp (term, "linux") || (!columns && !strcmp (term, "dumb"))))
        return bind_or_print (var, "-1", 1);
      return bind_or_print (var, columns ? "80" : "24", 1);
    }
  if (!strcmp (cap, "colors"))
    return bind_or_print (var, !strcmp (term, "vt100") || !strcmp (term, "dumb") ? "-1" :
                          !strcmp (term, "xterm") || !strcmp (term, "linux") ? "8" : "256", 1);
  if (!strcmp (cap, "longname"))
    {
      static const char *names[] = {
        "xterm with 256 colors", "xterm terminal emulator (X Window System)",
        "GNU Screen with 256 colors", "tmux with 256 colors", "Linux console",
        "DEC VT100 (w/advanced video)", "80-column dumb tty"
      };
      if (st.found)
        return bind_or_print (var, st.name, 1);
      for (n = 0; terms[n]; n++)
        if (!strcmp (term, terms[n])) return bind_or_print (var, names[n], 0);
    }

  return EXECUTION_SUCCESS;
}

extern WORD_LIST *make_word_list (WORD_DESC *, WORD_LIST *);
extern WORD_DESC *make_word (const char *);
extern void dispose_words (WORD_LIST *);

/* tput -S (ncurses tput(1)): one "CAP [ARGS...]" per line of standard
   input, blank lines skipped. An unknown capability or terminal stops
   with its usual status (4, 3); a line that reports "absent" (status 1)
   counts as not interpreted, and the status is then 4 plus that count,
   as ncurses 6.5 exits. Operands on the command line are ignored. */
/* How many WORDS are parameters of the capability CAP where no compiled entry
   tells: numbers after a string; -1 for the others. */
static int
tp_parameters (const char *cap, WORD_LIST *words)
{
  static const char *const plain[] = {
    "cols", "columns", "lines", "rows", "colors", "longname", "clear", "init", "reset", NULL
  };
  int n = 0;

  for (int i = 0; plain[i]; i++)
    if (!strcmp (cap, plain[i]))
      return -1;
  if (boolean_index (cap) >= 0)
    return -1;
  for (; n < 9 && words; n++, words = words->next)
    {
      char *end;
      long number = strtol (words->word->word, &end, 0);
      if (number < 0 || end == words->word->word || *end)
        break;
    }
  return n;
}

/* Each capability among WORDS with the parameters after it. The status is
   the last one's; an unknown capability or terminal ends the run. */
static int
emit_words (WORD_LIST *words, const char *term, int explicit_term, int no_scrollback, int *failed)
{
  int rc = EXECUTION_SUCCESS;

  while (words)
    {
      const char *cap = words->word->word;
      int n;
      WORD_LIST *args = NULL, **tail = &args;

      words = words->next;
      if (term && *term && strcmp (cap, "longname") && !tp_leave_curated (cap))
        {
          int used = 0;
          rc = emit_compiled (term, cap, words, NULL, no_scrollback, 0, &used);
          for (; used > 0 && words; used--)
            words = words->next;
          if (failed && (rc == 1 || (rc == 2 && !strcmp (cap, "clear"))))
            {
              ++*failed;
              rc = EXECUTION_SUCCESS;
              continue;
            }
          if (rc > 0)
            break;
          if (rc == 0)
            continue;
          rc = EXECUTION_SUCCESS;
        }
      n = tp_parameters (cap, words);
      for (int i = 0; i < n; i++, words = words->next)
        {
          /* In decimal: the parameters of the tables are read that way. */
          char *end, text[32];
          long v = strtol (words->word->word, &end, 0);
          snprintf (text, sizeof text, "%ld", v);
          *tail = make_word_list (make_word (*end ? words->word->word : text), (WORD_LIST *) NULL);
          tail = &(*tail)->next;
        }
      /* Alone, a string is printed as it is stored; with words after it, it
         is expanded, with zeros. */
      if (words && !args && n >= 0)
        args = make_word_list (make_word ("0"), (WORD_LIST *) NULL);
      rc = emit_cap (cap, args, NULL, term, explicit_term, no_scrollback);
      dispose_words (args);
      if (failed && rc == 1)
        {
          ++*failed;
          rc = EXECUTION_SUCCESS;
        }
      if (rc != EXECUTION_SUCCESS)
        break;
    }
  return rc;
}

/* Say it when TERM has an entry for no terminal in particular. */
static int
tp_generic (const char *term)
{
  if (!term || bashos_term_known (term) != 0)
    return 0;
  fprintf (stderr, "tput: unknown terminal \"%s\"\n", term);
  return 1;
}

static int
tput_read_stdin (const char *term, int explicit_term, int no_scrollback)
{
  char *line = NULL;
  size_t cap = 0;
  ssize_t len;
  int failed = 0, rc = EXECUTION_SUCCESS;

  while ((len = getline (&line, &cap, stdin)) >= 0)
    {
      WORD_LIST *words = NULL, **tail = &words;
      char *p = line, *w;
      int r;

      if (len && line[len - 1] == '\n')
        line[len - 1] = '\0';
      while ((w = strtok (p, " \t\r")) != NULL)
        {
          p = NULL;
          *tail = make_word_list (make_word (w), (WORD_LIST *) NULL);
          tail = &(*tail)->next;
        }
      if (!words)
        continue;
      r = emit_words (words, term, explicit_term, no_scrollback, &failed);
      dispose_words (words);
      if (r != 0)
        {
          rc = r;
          break;
        }
    }
  free (line);
  clearerr (stdin);
  if (rc == EXECUTION_SUCCESS && failed)
    rc = failed > 251 ? 255 : 4 + failed;
  return rc;
}

static int
is_verb (const char *w)
{
  return !strcmp (w, "query") || !strcmp (w, "cap-list") || !strcmp (w, "entry-list")
         || !strcmp (w, "info");
}

static int
tput_run (WORD_LIST *list)
{
  const char *term = getenv ("TERM");
  const char *var = NULL;
  const char *verb;
  int i, explicit_term = 0, from_stdin = 0, no_scrollback = 0;

  tp_verbose = 0;

  if (list && (!strcmp (list->word->word, "--help") || !strcmp (list->word->word, "-h")))
    {
      char *const *dp;
      for (dp = tput_doc; *dp; dp++)
        puts (*dp);
      return (EXECUTION_SUCCESS);
    }
  /* The shell's own verbs, whose options follow them. */
  WORD_LIST *first = list;
  while (first && !strncmp (first->word->word, "-T", 2))
    {
      const char *type = first->word->word + 2;
      if (!*type && first->next)
        { first = first->next; type = first->word->word; }
      first = first->next;
      if (first && is_verb (first->word->word))
        { term = type; explicit_term = 1; list = first; }
    }
  if (!list || !is_verb (list->word->word))
    {
      bos_getopt g;
      int c, rc = EXECUTION_SUCCESS;
      SHELL_VAR *v = find_variable ("TERM");

      bos_getopt_init (&g, "tput", "ST:Vvx", NULL, list);
      g.no_hint = 1;
      while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
          {
          case 'S': from_stdin = 1; break;
          case 'T': term = g.optarg; explicit_term = 1; break;
          case 'x': no_scrollback = 1; break;
          case 'v': tp_verbose = 1; break;
          case 'V': puts ("ncurses 6.5.20250216"); goto done;
          default: goto usage;
          }
      if (!from_stdin && !g.noperands)
        {
        usage:
          fputs ("Usage: tput [-v] [-T TERM] [-x] CAPABILITY [PARAMETER...]...\n"
                 "       tput [-v] [-T TERM] [-x] -S < FILE\n"
                 "       tput -V\n"
                 "  -S    read the capabilities from standard input, line by line\n"
                 "  -T    the terminal type, in place of $TERM\n"
                 "  -v    say when a capability has too many or too few parameters\n"
                 "  -x    clear: keep what has scrolled away\n", stderr);
          rc = 2;
        }
      else if (!explicit_term && (!v || !exported_p (v) || !term || !*term))
        {
          builtin_error ("No value for $TERM and no -T specified");
          rc = 2;
        }
      else if (tp_generic (term))
        rc = 3;
      else if (from_stdin)
        rc = tput_read_stdin (term, explicit_term, no_scrollback);
      else
        {
          WORD_LIST *words = NULL;
          for (i = g.noperands - 1; i >= 0; i--)
            words = make_word_list (make_word (g.operands[i]), words);
          rc = emit_words (words, term, explicit_term, no_scrollback, NULL);
          dispose_words (words);
        }
    done:
      bos_getopt_free (&g);
      return rc;
    }
  verb = list->word->word;
  list = list->next;

  if (!strcmp (verb, "entry-list"))
    {
      DIR *d;
      for (i = 0; terms[i]; i++) puts (terms[i]);
      d = opendir (side_dir_primary ());
      if (!d && strcmp (side_dir_primary (), BTP_COMPAT_DIR))
        d = opendir (BTP_COMPAT_DIR);
      if (d)
        {
          struct dirent *de;
          while ((de = readdir (d)) != NULL)
            {
              if (de->d_name[0] == '.')
                continue;
              if (safe_term_name (de->d_name))
                puts (de->d_name);
            }
          closedir (d);
        }
      return EXECUTION_SUCCESS;
    }
  if (!strcmp (verb, "cap-list"))
    {
      while (list)
        {
          const char *w = list->word->word;
          if (!strcmp (w, "-T") && list->next) { list = list->next; term = list->word->word; explicit_term = 1; }
          else if (!strcmp (w, "-V") && list->next) { list = list->next; var = list->word->word; }
          else { builtin_error ("unknown cap-list arg: %s", w); return EX_USAGE; }
          list = list->next;
        }
      if (term && *term)
        {
          sideterm st;
          if (load_side_term (&st, term))
            {
              if (var)
                {
                  char joined[1024] = "";
                  for (i = 0; i < st.ncap; i++)
                    {
                      if (i) strncat (joined, " ", sizeof joined - strlen (joined) - 1);
                      strncat (joined, st.caps[i].key, sizeof joined - strlen (joined) - 1);
                    }
                  builtin_bind_variable ((char *) var, joined, 0);
                }
              else
                for (i = 0; i < st.ncap; i++) puts (st.caps[i].key);
              return EXECUTION_SUCCESS;
            }
          if (!known_term (term))
            {
              fprintf (stderr, "tput: unknown terminal \"%s\"\n", term);
              return 3;
            }
        }
      if (var)
        {
          char joined[1024] = "";
          for (i = 0; caps[i]; i++)
            {
              if (i) strncat (joined, " ", sizeof joined - strlen (joined) - 1);
              strncat (joined, caps[i], sizeof joined - strlen (joined) - 1);
            }
          builtin_bind_variable ((char *) var, joined, 0);
        }
      else
        for (i = 0; caps[i]; i++) puts (caps[i]);
      return EXECUTION_SUCCESS;
    }
  if (!strcmp (verb, "info"))
    {
      while (list)
        {
          const char *w = list->word->word;
          if (!strcmp (w, "-T") && list->next) { list = list->next; term = list->word->word; explicit_term = 1; }
          else { builtin_error ("unknown info arg: %s", w); return EX_USAGE; }
          list = list->next;
        }
      if (!term || !*term) term = "xterm-256color";
      if (!known_term (term))
        {
          sideterm st;
          if (load_side_term (&st, term))
            {
              printf ("name=%s\n", st.name[0] ? st.name : term);
              for (i = 0; i < st.ncap; i++)
                if (!strcmp (st.caps[i].key, "cols") ||
                    !strcmp (st.caps[i].key, "lines") ||
                    !strcmp (st.caps[i].key, "colors"))
                  printf ("%s=%s\n", st.caps[i].key, st.caps[i].val);
              return EXECUTION_SUCCESS;
            }
          fprintf (stderr, "tput: unknown terminal \"%s\"\n", term);
          return 3;
        }
      printf ("name=%s\ncols=80\nlines=24\ncolors=%s\n", term,
              !strcmp (term, "dumb") || !strcmp (term, "vt100") ? "-1" :
              !strcmp (term, "linux") || !strcmp (term, "xterm") ? "8" : "256");
      return EXECUTION_SUCCESS;
    }
  if (!strcmp (verb, "query"))
    {
      const char *cap;
      if (!list) { builtin_error ("query needs CAP"); return EX_USAGE; }
      cap = list->word->word;
      list = list->next;
      while (list && list->word->word[0] == '-')
        {
          const char *w = list->word->word;
          if (!strcmp (w, "-T") && list->next) { list = list->next; term = list->word->word; explicit_term = 1; }
          else if (!strcmp (w, "-V") && list->next) { list = list->next; var = list->word->word; }
          else if (isdigit ((unsigned char) w[1])) break;
          else { builtin_error ("unknown or incomplete query option: %s", w); return EX_USAGE; }
          list = list->next;
        }
      return emit_cap (cap, list, var, term, explicit_term, no_scrollback);
    }

  return EX_USAGE;
}

int
tput_builtin (WORD_LIST *list)
{
  int status;

  bt_compiled_hold (1);
  status = tput_run (list);
  bt_compiled_hold (0);
  return status;
}

char *tput_doc[] = {
  "Query a curated terminfo-compatible ANSI capability table.",
  "",
  "    tput query CAP [-T TERM] [-V VAR] [ARGS...]",
  "    tput [-x] [-T TERM] CAP [ARGS...] [CAP [ARGS...]]...",
  "    tput [-T TERM] -S < FILE        one CAP [ARGS...] per input line",
  "    tput cap-list [-T TERM] [-V VAR]",
  "    tput entry-list",
  "    tput info [-T TERM]",
  "",
  "Common boolean queries return 0 for true and 1 for false, without output.",
  "With no parameters, parameterized strings are returned verbatim.",
  "Statuses: 2 for usage/missing TERM, 3 for unknown terminal, 4 for unknown CAP.",
  "With -S: 0 when all is there, 4 plus the number of absent capabilities;",
  "an unknown CAP or terminal stops with 4 or 3.",
  "A compiled terminfo entry (TERMINFO, ~/.terminfo, TERMINFO_DIRS, or the",
  "system database) comes first, with all of terminfo's parameter language;",
  "the built-in table answers where there is none.",
  "reset restores each disabled special character and keeps the others.",
  "init restores only a disabled erase, intr, or kill.",
  "Supported terminal entries: xterm-256color, xterm, screen-256color,",
  "tmux-256color, linux, vt100, dumb.",
  "Sidecar entries: BASHTPUT_TERMINFO_DIR/TERM or /etc/bash-os/terminfo.d/TERM,",
  "with key=value lines and escapes like \\E, \\n, and %i%p1%d parameters.",
  (char *)NULL
};

struct builtin tput_struct = {
  "tput",
  tput_builtin,
  BUILTIN_ENABLED,
  tput_doc,
  "tput query CAP [-T TERM] [-V VAR]",
  0
};
