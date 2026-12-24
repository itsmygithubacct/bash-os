/* SPDX-License-Identifier: MIT */
/* watch.c — run a command periodically and show its output, as procps-ng
 * watch(1) does. Loadable for bash.
 *
 * On a terminal the output is laid out on a grid of cells the size of the
 * screen, below a title row and a blank one (-t drops both). What does not
 * fit is not shown. The frame is drawn on the terminal's alternate screen,
 * and only rows that changed are drawn again, so nothing is left in the
 * scrollback and the shell's screen comes back at the end. -d, -g and -q
 * compare the cells of two frames, that is, what can be seen.
 *
 * Elsewhere (a pipe or a file) there is no screen to draw: each run's
 * output is passed on as it is, and -d, -g and -q compare its bytes.
 *
 * Without -x the words are joined with spaces and run as a shell command,
 * with -x they are run as they are. The command's output and errors are
 * both shown on a terminal.
 *
 * SIGINT, SIGTERM and SIGHUP end the loop with status 0.
 *
 * Companion wrapper:
 *     /bash-os/watch.sh                        (POSIX command-name shim)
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
 * OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <wchar.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/types.h>
#include <sys/wait.h>

#include "loadables.h"
#include "utility-signal.h"
#include "command-run.h"
#include "gnu-longopt.h"

/* This library may be omitted from a minimal shell build. */
extern int bt_compiled_lookup (const char *, const char *, int *, int32_t *, char **, int *)
    __attribute__ ((weak));

extern char *watch_doc[];
extern pid_t dollar_dollar_pid;

enum { BW_BOLD = 1, BW_DIM = 2, BW_ITALIC = 4, BW_UNDERLINE = 8, BW_BLINK = 16, BW_REVERSE = 32 };

/* One column of the screen. The second column of a wide character is an
   empty cell of width 0. Colours are 0 to 15, or -1 for the default. */
struct bw_cell
{
  char text[15];                /* a character and its combining marks */
  unsigned char width;
  unsigned char attr;
  signed char fg, bg;
  unsigned char lit;            /* -d: shown as changed */
};

struct bw_grid
{
  struct bw_cell *cells;
  int rows, cols;
};

struct bw_buffer
{
  char *data;
  size_t len;
};

enum { BW_CUP, BW_CLEAR, BW_EL, BW_SMCUP, BW_RMCUP, BW_CAPS };
static const char *const bw_cap_name[BW_CAPS] = { "cup", "clear", "el", "smcup", "rmcup" };
static const char *const bw_cap_common[BW_CAPS] = {
  "\033[%i%p1%d;%p2%dH", "\033[H\033[2J", "\033[K", "\033[?1049h", "\033[?1049l"
};

struct bw_options
{
  struct timespec interval;
  int exec, beep, errexit, chgexit, diff, permanent, no_title, no_wrap, no_color;
  int precise, no_rerun;
  long long equexit;            /* -q: runs without a change, or -1 */
};

struct bw_state
{
  struct bw_options opt;
  const char *command;
  char **argv;
  int tty;
  int rows, cols, colors;
  char *cap[BW_CAPS];
  int entered;                  /* the alternate screen is on */
  int fresh;                    /* the whole screen must be drawn */
  struct termios saved;
  int have_termios;
  struct bw_grid now, before, first, shown;
  struct bw_buffer out, last_out, first_out;
  unsigned long runs, same;
  int bell;
  FILE *term;
};

static volatile sig_atomic_t bw_stop, bw_child, bw_resized, bw_suspended;

static void
bw_stop_handler (int signo)
{
  bw_stop = signo;
  pid_t child = bw_child;
  if (child > 0)
    (void) kill (child, SIGTERM);
}

static int
bw_ends (void)
{
  return bw_stop || bos_program_is_dead ();
}

static void
bw_winch_handler (int signo)
{
  (void) signo;
  bw_resized = 1;
}

static void
bw_tstp_handler (int signo)
{
  (void) signo;
  bw_suspended = 1;
}

/* ---- the terminal ---- */

/* Find the screen's size and strings. 0: this terminal type is unknown. */
static int
bw_open_terminal (struct bw_state *s)
{
  const char *term = getenv ("TERM");
  char *test = NULL;
  int known, database = 0;
  int32_t colors = -1;

  if (term == NULL || *term == '\0')
    term = "unknown";
  if (bt_compiled_lookup)
    {
      bt_compiled_lookup ("xterm", "cup", NULL, NULL, &test, NULL);
      database = test != NULL;
      free (test);
      test = NULL;
    }
  if (database)
    {
      bt_compiled_lookup (term, "cr", NULL, NULL, &test, NULL);
      known = test != NULL;
      free (test);
      if (known)
        bt_compiled_lookup (term, "colors", NULL, &colors, NULL, NULL);
    }
  else
    {
      known = strcmp (term, "unknown") != 0;
      colors = 8;
    }
  if (!known)
    {
      fprintf (stderr, "Error opening terminal: %s.\n", term);
      return 0;
    }
  s->colors = colors;
  if (colors <= 0)
    s->opt.no_color = 1;
  for (int i = 0; i < BW_CAPS; i++)
    {
      if (database)
        bt_compiled_lookup (term, bw_cap_name[i], NULL, NULL, &s->cap[i], NULL);
      else if (strcmp (term, "dumb") != 0)
        s->cap[i] = strdup (bw_cap_common[i]);
      /* Leave out the padding a string may ask for. */
      if (s->cap[i] && i != BW_CUP)
        s->cap[i][strcspn (s->cap[i], "$")] = '\0';
    }
  return 1;
}

static void
bw_measure (struct bw_state *s)
{
  struct winsize ws;
  s->rows = 24;
  s->cols = 80;
  if (ioctl (STDOUT_FILENO, TIOCGWINSZ, &ws) == 0)
    {
      if (ws.ws_row > 0) s->rows = ws.ws_row;
      if (ws.ws_col > 0) s->cols = ws.ws_col;
    }
  s->fresh = 1;
}

/* Typed characters are neither shown nor kept until the end of a line. */
static void
bw_quiet_keys (struct bw_state *s)
{
  struct termios t;
  if (!s->tty || tcgetattr (STDOUT_FILENO, &t) < 0)
    return;
  if (!s->have_termios)
    s->saved = t;
  s->have_termios = 1;
  t.c_lflag &= ~(tcflag_t) (ICANON | ECHO);
  t.c_cc[VMIN] = 1;
  t.c_cc[VTIME] = 0;
  (void) tcsetattr (STDOUT_FILENO, TCSANOW, &t);
}

/* Every terminal with cursor addressing that the database names and that
   people use takes the ANSI sequence. */
static void
bw_move (struct bw_state *s, int row, int col)
{
  fprintf (s->term, "\033[%d;%dH", row + 1, col + 1);
}

static void
bw_put_cap (struct bw_state *s, int cap)
{
  if (s->cap[cap])
    fputs (s->cap[cap], s->term);
}

static void
bw_leave_screen (struct bw_state *s)
{
  if (s->entered)
    {
      bw_move (s, s->rows - 1, 0);
      bw_put_cap (s, BW_RMCUP);
      fputc ('\r', s->term);
      fflush (s->term);
      s->entered = 0;
    }
  if (s->have_termios)
    (void) tcsetattr (STDOUT_FILENO, TCSADRAIN, &s->saved);
}

/* ^Z: give the screen back, stop, and draw again when continued. */
static void
bw_suspend (struct bw_state *s)
{
  struct sigaction dfl, old;
  sigset_t set, mask;

  bw_suspended = 0;
  bw_leave_screen (s);
  memset (&dfl, 0, sizeof dfl);
  dfl.sa_handler = SIG_DFL;
  sigemptyset (&dfl.sa_mask);
  sigaction (SIGTSTP, &dfl, &old);
  sigemptyset (&set);
  sigaddset (&set, SIGTSTP);
  sigprocmask (SIG_UNBLOCK, &set, &mask);
  raise (SIGTSTP);
  sigprocmask (SIG_SETMASK, &mask, NULL);
  sigaction (SIGTSTP, &old, NULL);
  bw_quiet_keys (s);
  s->fresh = 1;
}

/* ---- laying out a frame ---- */

static void
bw_free_grid (struct bw_grid *g)
{
  free (g->cells);
  memset (g, 0, sizeof *g);
}

static int
bw_new_grid (struct bw_grid *g, int rows, int cols)
{
  bw_free_grid (g);
  g->cells = calloc ((size_t) rows * (size_t) cols, sizeof *g->cells);
  if (g->cells == NULL)
    {
      builtin_error ("%s", strerror (errno));
      return -1;
    }
  g->rows = rows;
  g->cols = cols;
  for (size_t i = 0; i < (size_t) rows * (size_t) cols; i++)
    {
      g->cells[i].text[0] = ' ';
      g->cells[i].width = 1;
      g->cells[i].fg = g->cells[i].bg = -1;
    }
  return 0;
}

static struct bw_cell *
bw_at (const struct bw_grid *g, int row, int col)
{
  return g->cells + (size_t) row * (size_t) g->cols + (size_t) col;
}

struct bw_pen
{
  struct bw_grid *grid;
  int row, col, last;           /* col is grid->cols after a full row */
  unsigned char attr;
  signed char fg, bg;
};

static void
bw_put (struct bw_pen *p, const char *text, size_t len, int width)
{
  struct bw_cell *c;
  if (p->row >= p->last || p->col + width > p->grid->cols)
    return;
  c = bw_at (p->grid, p->row, p->col);
  /* Half of a wide character does not stay. */
  if (c->width == 0 && p->col > 0)
    {
      c[-1].text[0] = ' ';
      c[-1].text[1] = '\0';
      c[-1].width = 1;
    }
  if (c->width == 2 && width == 1 && p->col + 1 < p->grid->cols)
    {
      c[1].text[0] = ' ';
      c[1].text[1] = '\0';
      c[1].width = 1;
    }
  memset (c->text, 0, sizeof c->text);
  memcpy (c->text, text, len);
  c->width = (unsigned char) width;
  c->attr = p->attr;
  c->fg = p->fg;
  c->bg = p->bg;
  if (width == 2)
    {
      c[1] = *c;
      c[1].text[0] = '\0';
      c[1].width = 0;
    }
}

/* Read the character at TEXT: its length, and its width in *WIDTH. A byte
   that is no character has width -1, and so has a control character. */
static size_t
bw_char (const char *text, size_t len, wchar_t *wc, int *width)
{
  mbstate_t state;
  size_t n;
  memset (&state, 0, sizeof state);
  n = mbrtowc (wc, text, len, &state);
  if (n == (size_t) -1 || n == (size_t) -2 || n == 0)
    {
      *wc = L'\0';
      *width = -1;
      return 1;
    }
  *width = wcwidth (*wc);
  return n;
}

/* Apply the numbers of an SGR sequence. Colours beyond the first 16 are
   not used, and an unknown number ends the sequence, as in watch. */
static void
bw_sgr (struct bw_pen *p, const char *text, size_t len)
{
  size_t at = 0;
  while (at <= len)
    {
      int n[5] = { 0 }, count = 0;
      size_t next = at;
      /* 38 and 48 take the numbers after them. */
      while (next <= len && count < 5)
        {
          int v = 0;
          while (next < len && isdigit ((unsigned char) text[next]))
            {
              if (v < 10000) v = v * 10 + text[next] - '0';
              next++;
            }
          next++;
          n[count++] = v;
          if (n[0] != 38 && n[0] != 48) break;
          if (count >= 2 && n[1] != 2 && n[1] != 5) break;
          if (count == 3 && n[1] == 5) break;
        }
      at = next;
      switch (n[0])
        {
        case 0: p->attr = 0; p->fg = p->bg = -1; break;
        case 1: p->attr |= BW_BOLD; break;
        case 2: p->attr |= BW_DIM; break;
        case 3: p->attr |= BW_ITALIC; break;
        case 4: p->attr |= BW_UNDERLINE; break;
        case 5: p->attr |= BW_BLINK; break;
        case 7: p->attr |= BW_REVERSE; break;
        case 22: p->attr &= (unsigned char) ~(BW_BOLD | BW_DIM); break;
        case 23: p->attr &= (unsigned char) ~BW_ITALIC; break;
        case 24: p->attr &= (unsigned char) ~BW_UNDERLINE; break;
        case 25: p->attr &= (unsigned char) ~BW_BLINK; break;
        case 27: p->attr &= (unsigned char) ~BW_REVERSE; break;
        case 21: break;
        case 38:
        case 48:
          if (count < 3 || n[1] != 5 || n[2] > 15)
            return;
          if (n[0] == 38) p->fg = (signed char) n[2];
          else p->bg = (signed char) n[2];
          break;
        case 39: p->fg = -1; break;
        case 49: p->bg = -1; break;
        default:
          if (n[0] >= 30 && n[0] <= 37) p->fg = (signed char) (n[0] - 30);
          else if (n[0] >= 40 && n[0] <= 47) p->bg = (signed char) (n[0] - 40);
          else if (n[0] >= 90 && n[0] <= 97) p->fg = (signed char) (n[0] - 90 + 8);
          else if (n[0] >= 100 && n[0] <= 107) p->bg = (signed char) (n[0] - 100 + 8);
          else return;
        }
    }
}

/* Pass over the escape sequence after the ESC at TEXT[-1], applying its
   colours. Returns the bytes it takes. */
static size_t
bw_escape (struct bw_pen *p, const char *text, size_t len)
{
  size_t n;
  if (len == 0)
    return 0;
  if (text[0] == '(')
    return len > 1 ? 2 : 1;
  if (text[0] != '[')
    return 0;
  for (n = 1; n < len && (isdigit ((unsigned char) text[n]) || text[n] == ';'); n++)
    ;
  if (n == len)
    return n;
  if (text[n] == 'm')
    bw_sgr (p, text + 1, n - 1);
  return text[n] == '\n' ? n : n + 1;
}

/* The letter of a ^X stays only when something follows it. */
static void
bw_clear_letter (struct bw_pen *p)
{
  struct bw_pen plain = *p;
  if (p->col >= p->grid->cols)
    return;
  plain.attr = 0;
  plain.fg = plain.bg = -1;
  bw_put (&plain, " ", 1, 1);
}

/* Lay the output out on the body of the screen. */
static void
bw_layout (struct bw_state *s, struct bw_grid *grid, int top)
{
  struct bw_pen p = { .grid = grid, .row = top, .last = grid->rows, .fg = -1, .bg = -1 };
  const char *text = s->out.data;
  size_t len = s->out.len, at = 0;

  while (at < len && p.row < p.last)
    {
      wchar_t wc;
      int width;
      size_t n = bw_char (text + at, len - at, &wc, &width);

      if (text[at] == '\033' && !s->opt.no_color)
        {
          at++;
          at += bw_escape (&p, text + at, len - at);
          continue;
        }
      if (text[at] == '\n')
        {
          at += n;
          /* Empty lines after a full row do not show. */
          while (p.col == grid->cols && at < len && text[at] == '\n')
            at++;
          bw_clear_letter (&p);
          p.row++;
          p.col = 0;
          /* -w drops what is past the edge, and the colours with it. */
          if (s->opt.no_wrap)
            {
              p.attr = 0;
              p.fg = p.bg = -1;
            }
          continue;
        }
      if (width == 0)
        {
          /* A combining mark goes with the character before it. */
          struct bw_cell *c;
          int col = p.col;
          while (col > 0 && bw_at (grid, p.row, col - 1)->width == 0) col--;
          if (col > 0)
            {
              c = bw_at (grid, p.row, col - 1);
              size_t have = strlen (c->text);
              if (have + n < sizeof c->text)
                memcpy (c->text + have, text + at, n);
            }
          at += n;
          continue;
        }
      if (p.col + (width == 2 ? 2 : 1) > grid->cols)
        {
          /* The row is full: go on below, or drop the rest with -w. */
          if (grid->cols == 1 && width == 2)
            {
              at += n;
              continue;
            }
          if (s->opt.no_wrap && p.col == grid->cols)
            {
              while (at < len && text[at] != '\n')
                {
                  if (text[at] == '\033' && !s->opt.no_color)
                    {
                      at++;
                      at += bw_escape (&p, text + at, len - at);
                    }
                  else
                    at++;
                }
              continue;
            }
          p.row++;
          p.col = 0;
          continue;
        }
      at += n;
      if (width > 0)
        {
          bw_put (&p, text + at - n, n < 15 ? n : 14, width);
          p.col += width;
        }
      else if (wc == L'\t')
        {
          bw_clear_letter (&p);
          p.col = (p.col | 7) + 1;
          if (p.col > grid->cols) p.col = grid->cols;
        }
      else if (wc == L'\0' || wc >= 0x80 || wc == L'\r' || wc == L'\b' || wc == L'\a')
        {
          /* These, and bytes that are no character, leave a column free. */
          if (wc == L'\a')
            s->bell = 1;
          p.col++;
        }
      else
        {
          /* ^X, whose letter the next character covers, as in watch. */
          char letter = (char) (wc ^ 0x40);
          bw_put (&p, "^", 1, 1);
          p.col++;
          bw_put (&p, &letter, 1, 1);
        }
    }
  if (p.row < p.last)
    bw_clear_letter (&p);
}

/* The title: the interval and the command, and at the right edge the host
   and the date. What has no room is cut or left out. */
static void
bw_title (struct bw_state *s, struct bw_grid *grid)
{
  struct bw_pen p = { .grid = grid, .last = 1, .fg = -1, .bg = -1 };
  char host[HOST_NAME_MAX + 1], date[64] = "", right[HOST_NAME_MAX + 80], left[64];
  time_t now = time (NULL);
  struct tm tm;
  const char *text;
  int room, left_width, need = 0;
  size_t len;

  if (gethostname (host, sizeof host) < 0)
    host[0] = '\0';
  host[sizeof host - 1] = '\0';
  if (localtime_r (&now, &tm))
    strftime (date, sizeof date, "%a %b %e %T %Y", &tm);
  snprintf (right, sizeof right, "%s: %s", host, date);
  left_width = snprintf (left, sizeof left, "Every %.1fs: ",
                         (double) s->opt.interval.tv_sec + (double) s->opt.interval.tv_nsec / 1e9);
  room = grid->cols - (int) strlen (right);
  if (room < 1)
    return;
  p.col = room;
  for (text = right; *text; text++, p.col++)
    bw_put (&p, text, 1, 1);

  room -= 2;
  if (room < left_width)
    return;
  p.col = 0;
  for (text = left; *text; text++, p.col++)
    bw_put (&p, text, 1, 1);
  if (room == left_width)
    return;

  /* Only the command's first line is shown. */
  text = s->command;
  len = strcspn (text, "\n");
  for (int pass = 0; pass < 2; pass++)
    {
      int limit = need > room ? room - 3 : room;
      int col = left_width;
      for (size_t at = 0; at < len; )
        {
          wchar_t wc;
          int width;
          size_t n = bw_char (text + at, len - at, &wc, &width);
          int step = wc == L'\t' ? 8 - col % 8 : width < 0 ? 1 : width;
          if (pass && col + step > limit)
            break;
          if (pass && width > 0)
            {
              p.col = col;
              bw_put (&p, text + at, n < 15 ? n : 14, width);
            }
          col += step;
          at += n;
        }
      need = pass ? need : col;
    }
  if (need > room)
    for (p.col = room - 3; p.col < room; p.col++)
      bw_put (&p, ".", 1, 1);
}

/* ---- drawing ---- */

static int
bw_same_cell (const struct bw_cell *a, const struct bw_cell *b)
{
  return strcmp (a->text, b->text) == 0 && a->width == b->width && a->attr == b->attr
         && a->fg == b->fg && a->bg == b->bg && a->lit == b->lit;
}

static void
bw_pen_on (struct bw_state *s, const struct bw_cell *c)
{
  static const struct { unsigned char attr; const char *code; } codes[] = {
    { BW_BOLD, ";1" }, { BW_DIM, ";2" }, { BW_ITALIC, ";3" },
    { BW_UNDERLINE, ";4" }, { BW_BLINK, ";5" }
  };
  if (c->lit)
    {
      fputs ("\033[0;7m", s->term);
      return;
    }
  fputs ("\033[0", s->term);
  for (size_t i = 0; i < sizeof codes / sizeof *codes; i++)
    if (c->attr & codes[i].attr)
      fputs (codes[i].code, s->term);
  if (c->attr & BW_REVERSE)
    fputs (";7", s->term);
  if (s->colors >= 8)
    {
      /* An 8-colour terminal shows the bright colours as the plain ones. */
      if (c->fg >= 0)
        fprintf (s->term, ";%d", c->fg < 8 ? 30 + c->fg
                                 : s->colors >= 16 ? 90 + c->fg - 8 : 30 + c->fg - 8);
      if (c->bg >= 0)
        fprintf (s->term, ";%d", c->bg < 8 ? 40 + c->bg
                                 : s->colors >= 16 ? 100 + c->bg - 8 : 40 + c->bg - 8);
    }
  fputc ('m', s->term);
}

static int
bw_plain_cell (const struct bw_cell *c)
{
  return c->attr == 0 && c->fg < 0 && c->bg < 0 && !c->lit;
}

static void
bw_draw_row (struct bw_state *s, const struct bw_grid *g, int row)
{
  static const struct bw_cell blank = { .text = " ", .width = 1, .fg = -1, .bg = -1 };
  const struct bw_cell *pen = &blank;
  int end = g->cols;
  while (end > 0 && bw_same_cell (bw_at (g, row, end - 1), &blank))
    end--;
  for (int col = 0; col < end; col++)
    {
      const struct bw_cell *c = bw_at (g, row, col);
      if (c->width == 0)
        continue;
      if (c->attr != pen->attr || c->fg != pen->fg || c->bg != pen->bg || c->lit != pen->lit)
        {
          if (bw_plain_cell (c))
            fputs ("\033[m", s->term);
          else
            bw_pen_on (s, c);
        }
      pen = c;
      fputs (c->text, s->term);
    }
  if (!bw_plain_cell (pen))
    fputs ("\033[m", s->term);
  if (end < g->cols)
    bw_put_cap (s, BW_EL);
}

static int
bw_draw (struct bw_state *s)
{
  const struct bw_grid *g = &s->now;

  if (s->cap[BW_CUP] == NULL)
    {
      /* No cursor addressing: the rows follow each other. */
      int last = g->rows - 1;
      while (last >= 0 && strspn (bw_at (g, last, 0)->text, " ") && last > 0)
        {
          int col = 0;
          while (col < g->cols && bw_at (g, last, col)->text[0] == ' ') col++;
          if (col < g->cols) break;
          last--;
        }
      for (int row = 0; row <= last; row++)
        {
          int end = g->cols;
          while (end > 0 && bw_at (g, row, end - 1)->text[0] == ' ') end--;
          for (int col = 0; col < end; col++)
            fputs (bw_at (g, row, col)->text, s->term);
          fputc ('\n', s->term);
        }
      fflush (s->term);
      return 0;
    }
  if (!s->entered)
    {
      bw_put_cap (s, BW_SMCUP);
      s->entered = 1;
      s->fresh = 1;
    }
  if (s->shown.rows != g->rows || s->shown.cols != g->cols)
    s->fresh = 1;
  if (s->fresh)
    {
      bw_put_cap (s, BW_CLEAR);
      if (bw_new_grid (&s->shown, g->rows, g->cols) < 0)
        return -1;
      s->fresh = 0;
    }
  for (int row = 0; row < g->rows; row++)
    for (int col = 0; col < g->cols; col++)
      if (!bw_same_cell (bw_at (g, row, col), bw_at (&s->shown, row, col)))
        {
          bw_move (s, row, 0);
          bw_draw_row (s, g, row);
          memcpy (bw_at (&s->shown, row, 0), bw_at (g, row, 0),
                  (size_t) g->cols * sizeof *g->cells);
          break;
        }
  bw_move (s, g->rows - 1, g->cols - 1);
  fflush (s->term);
  return 0;
}

/* ---- comparing ---- */

/* Whether two cells hold different characters, leaving combining marks out. */
static int
bw_other (const struct bw_cell *a, const struct bw_cell *b)
{
  size_t n = 1;
  while (((unsigned char) a->text[n] & 0xc0) == 0x80 && n < 4) n++;
  return strncmp (a->text, b->text, n) != 0
         || ((unsigned char) b->text[n] & 0xc0) == 0x80;
}

/* Mark the cells of the body that differ from OLD. KEEP leaves a cell
   marked that was marked in KEEP. */
static void
bw_mark (struct bw_grid *now, const struct bw_grid *old, const struct bw_grid *keep, int top)
{
  if (old->rows != now->rows || old->cols != now->cols)
    return;
  for (int row = top; row < now->rows; row++)
    for (int col = 0; col < now->cols; col++)
      {
        struct bw_cell *c = bw_at (now, row, col);
        c->lit = bw_other (c, bw_at (old, row, col))
                 || (keep && keep->rows == now->rows && keep->cols == now->cols
                     && bw_at (keep, row, col)->lit);
      }
}

static int
bw_seen_change (const struct bw_grid *now, const struct bw_grid *old, int top)
{
  if (old->rows != now->rows || old->cols != now->cols)
    return 0;
  for (int row = top; row < now->rows; row++)
    for (int col = 0; col < now->cols; col++)
      if (bw_other (bw_at (now, row, col), bw_at (old, row, col)))
        return 1;
  return 0;
}

/* Off a terminal: write the output, with the bytes that differ from OLD in
   reverse video. */
static int
bw_write_diff (const struct bw_buffer *now, const struct bw_buffer *old)
{
  int lit = 0;
  for (size_t i = 0; i < now->len; i++)
    {
      int differ = old->data && (i >= old->len || now->data[i] != old->data[i]);
      if (differ != lit)
        fputs (differ ? "\033[7m" : "\033[27m", stdout);
      lit = differ;
      putchar (now->data[i]);
    }
  if (lit)
    fputs ("\033[27m", stdout);
  return fflush (stdout) == EOF || ferror (stdout) ? -1 : 0;
}

/* ---- running the command ---- */

static int
bw_read_output (struct bw_state *s, int fd)
{
  size_t cap = 0;
  s->out.data = NULL;
  s->out.len = 0;
  for (;;)
    {
      if (cap - s->out.len < 1024)
        {
          char *more = realloc (s->out.data, cap ? cap * 2 : 8192);
          if (more == NULL)
            {
              builtin_error ("%s", strerror (errno));
              return -1;
            }
          s->out.data = more;
          cap = cap ? cap * 2 : 8192;
        }
      ssize_t n = read (fd, s->out.data + s->out.len, cap - s->out.len);
      if (n < 0 && errno == EINTR)
        {
          if (bw_suspended) bw_suspend (s);
          if (bw_ends ()) return 0;
          continue;
        }
      if (n <= 0)
        return 0;
      s->out.len += (size_t) n;
    }
}

static void
bw_run_command (struct bw_state *s, int out)
{
  /* A terminal shows what the command writes as errors, too. */
  dup2 (out, STDOUT_FILENO);
  if (s->tty)
    dup2 (out, STDERR_FILENO);
  if (out > STDERR_FILENO)
    close (out);
  bos_prepare_child ();
  signal (SIGINT, SIG_DFL);
  signal (SIGTERM, SIG_DFL);
  signal (SIGHUP, SIG_DFL);
  if (s->tty)
    {
      char size[2][16];
      snprintf (size[0], sizeof size[0], "%d", s->cols);
      snprintf (size[1], sizeof size[1], "%d", s->rows);
      static const char *const names[] = { "COLUMNS", "LINES" };
      for (int i = 0; i < 2; i++)
        {
          SHELL_VAR *v = bind_variable (names[i], size[i], 0);
          if (v) VSETATTR (v, att_exported);
        }
      array_needs_making = 1;
      maybe_make_export_env ();
    }
  if (s->opt.exec)
    {
      bos_run_program (s->argv[0], s->argv, NULL);
      execvp (s->argv[0], s->argv);
      int err = errno;
      fprintf (stderr, "watch: unable to execute '%s': %s\n", s->argv[0], strerror (err));
      _exit (err == ENOENT ? 127 : 126);
    }
  char *eval_argv[] = { "eval", "--", (char *) s->command, NULL };
  char *sh_argv[] = { "sh", "-c", "--", (char *) s->command, NULL };
  execvp (sh_argv[0], sh_argv);
  /* Without a sh this shell runs the command. */
  dollar_dollar_pid = getpid ();
  bos_run_builtin ("eval", eval_argv, NULL);
  fprintf (stderr, "watch: sh: %s\n", strerror (errno));
  _exit (127);
}

/* Run the command once and keep its output. Its wait status, or -1. */
static int
bw_run (struct bw_state *s)
{
  struct sigaction dfl, old_chld;
  sigset_t chld, mask;
  int pfd[2], status = 0, result;

  if (pipe (pfd) < 0)
    {
      builtin_error ("pipe: %s", strerror (errno));
      return -1;
    }
  /* The shell must not reap this child. */
  memset (&dfl, 0, sizeof dfl);
  dfl.sa_handler = SIG_DFL;
  sigemptyset (&dfl.sa_mask);
  sigaction (SIGCHLD, &dfl, &old_chld);
  sigemptyset (&chld);
  sigaddset (&chld, SIGCHLD);
  sigprocmask (SIG_BLOCK, &chld, &mask);

  fflush (NULL);
  pid_t pid = fork ();
  if (pid == 0)
    {
      sigprocmask (SIG_SETMASK, &mask, NULL);
      close (pfd[0]);
      bw_run_command (s, pfd[1]);
      _exit (127);
    }
  close (pfd[1]);
  if (pid < 0)
    {
      builtin_error ("fork: %s", strerror (errno));
      result = -1;
    }
  else
    {
      bw_child = pid;
      if (bw_ends ())
        kill (pid, SIGTERM);
      result = bw_read_output (s, pfd[0]);
      while (waitpid (pid, &status, 0) < 0)
        {
          if (errno != EINTR)
            {
              builtin_error ("waitpid: %s", strerror (errno));
              result = -1;
              break;
            }
          if (bw_suspended) bw_suspend (s);
        }
      bw_child = 0;
    }
  close (pfd[0]);
  sigprocmask (SIG_SETMASK, &mask, NULL);
  sigaction (SIGCHLD, &old_chld, NULL);
  return result < 0 ? -1 : status;
}

/* ---- the loop ---- */

/* Show the output of the last run. 1 when what it shows has changed since
   the run before, -1 on an error. */
static int
bw_show (struct bw_state *s, int again)
{
  int changed = 0, top = s->opt.no_title ? 0 : 2;

  if (!s->tty)
    {
      struct bw_buffer *old = s->opt.permanent ? &s->first_out : &s->last_out;
      changed = s->runs > 1 && (s->out.len != s->last_out.len
                                || memcmp (s->out.data, s->last_out.data, s->out.len) != 0);
      static const struct bw_buffer none;
      return bw_write_diff (&s->out, s->opt.diff ? old : &none) < 0 ? -1 : changed;
    }
  if (!again)
    {
      bw_free_grid (&s->before);
      s->before = s->now;
      memset (&s->now, 0, sizeof s->now);
    }
  if (bw_new_grid (&s->now, s->rows, s->cols) < 0)
    return -1;
  if (top)
    bw_title (s, &s->now);
  s->bell = 0;
  bw_layout (s, &s->now, top);
  if (s->bell && !again)
    fputc ('\a', s->term);
  changed = bw_seen_change (&s->now, &s->before, top);
  if (s->opt.diff && !again)
    {
      if (!s->opt.permanent)
        bw_mark (&s->now, &s->before, NULL, top);
      else if (s->first.rows != s->rows || s->first.cols != s->cols)
        {
          if (bw_new_grid (&s->first, s->rows, s->cols) < 0)
            return -1;
          memcpy (s->first.cells, s->now.cells,
                  (size_t) s->rows * (size_t) s->cols * sizeof *s->now.cells);
        }
      else
        bw_mark (&s->now, &s->first, &s->before, top);
    }
  return bw_draw (s) < 0 ? -1 : changed;
}

/* Wait until TARGET. 0: it is time; 1: the window changed; 2: stop. */
static int
bw_wait (struct bw_state *s, const struct timespec *target)
{
  sigset_t set, old;
  int result = 0;
  /* Signals are let in only during the wait, so that none is missed
     between the test of its flag and the wait. */
  sigemptyset (&set);
  sigaddset (&set, SIGWINCH);
  sigaddset (&set, SIGINT);
  sigaddset (&set, SIGTERM);
  sigaddset (&set, SIGHUP);
  sigaddset (&set, SIGTSTP);
  sigprocmask (SIG_BLOCK, &set, &old);
  for (;;)
    {
      struct timespec now, delay;
      if (bw_ends ()) { result = 2; break; }
      if (bw_suspended)
        {
          bw_suspend (s);
          bw_resized = 1;
        }
      if (bw_resized) { result = 1; break; }
      clock_gettime (CLOCK_MONOTONIC, &now);
      delay.tv_sec = target->tv_sec - now.tv_sec;
      delay.tv_nsec = target->tv_nsec - now.tv_nsec;
      if (delay.tv_nsec < 0) { delay.tv_sec--; delay.tv_nsec += 1000000000L; }
      if (delay.tv_sec < 0)
        break;
      if (pselect (0, NULL, NULL, NULL, &delay, &old) == 0)
        break;
    }
  sigprocmask (SIG_SETMASK, &old, NULL);
  return result;
}

/* -e: say why watch ends, and wait for a key when there are keys. */
static int
bw_failed (struct bw_state *s)
{
  static const char message[] = "command exit with a non-zero status, press a key to exit";
  char key;
  if (!s->tty)
    return 8;
  if (s->entered)
    {
      bw_move (s, s->rows - 1, 0);
      fprintf (s->term, "%.*s", s->cols, message);
      if ((int) sizeof message - 1 < s->cols)
        bw_put_cap (s, BW_EL);
    }
  else
    fprintf (s->term, "%s\n", message);
  fflush (s->term);
  while (!bw_ends () && read (STDIN_FILENO, &key, 1) < 0 && errno == EINTR)
    if (bw_suspended)
      {
        bw_suspend (s);
        bw_draw (s);
      }
  return bw_ends () ? EXECUTION_SUCCESS : 8;
}

static void
bw_keep (struct bw_buffer *to, const struct bw_buffer *from)
{
  free (to->data);
  *to = *from;
}

static int
bw_loop (struct bw_state *s)
{
  struct timespec next;
  clock_gettime (CLOCK_MONOTONIC, &next);
  while (!bw_ends ())
    {
      bw_resized = 0;
      if (s->tty)
        bw_measure (s);
      /* Only a new size or a new screen needs all of it drawn. */
      s->fresh = s->shown.rows != s->rows || s->shown.cols != s->cols || !s->entered;
      int status = bw_run (s);
      if (bw_ends ()) break;
      if (status < 0) return EXECUTION_FAILURE;
      s->runs++;
      if (status != 0 && s->opt.beep)
        {
          putchar ('\a');
          fflush (stdout);
        }
      int changed = bw_show (s, 0);
      if (changed < 0) return EXECUTION_FAILURE;
      if (s->opt.permanent && s->runs == 1 && !s->tty
          && (s->first_out.data = malloc (s->out.len + 1)) != NULL)
        {
          memcpy (s->first_out.data, s->out.data, s->out.len);
          s->first_out.len = s->out.len;
        }
      if (status != 0 && s->opt.errexit)
        return bw_failed (s);
      if (s->opt.chgexit && changed)
        break;
      if (s->opt.equexit >= 0)
        {
          s->same = changed || s->runs == 1 ? 0 : s->same + 1;
          if (s->same >= (unsigned long long) s->opt.equexit)
            break;
        }

      /* The pause follows the command; -p keeps to the times the runs
         would begin if the command took no time. */
      if (!s->opt.precise)
        clock_gettime (CLOCK_MONOTONIC, &next);
      next.tv_sec += s->opt.interval.tv_sec;
      next.tv_nsec += s->opt.interval.tv_nsec;
      if (next.tv_nsec >= 1000000000L) { next.tv_sec++; next.tv_nsec -= 1000000000L; }

      int event;
      while ((event = bw_wait (s, &next)) == 1 && (s->opt.no_rerun || !s->tty))
        {
          /* -r: only lay the last output out again. */
          bw_resized = 0;
          if (!s->tty) continue;
          bw_measure (s);
          if (bw_show (s, 1) < 0) return EXECUTION_FAILURE;
        }
      bw_keep (&s->last_out, &s->out);
      s->out.data = NULL;
      if (event == 2) break;
      if (event == 1)
        clock_gettime (CLOCK_MONOTONIC, &next);
    }
  return EXECUTION_SUCCESS;
}

/* ---- options ---- */

static const struct bos_longopt bw_longopts[] = {
  { "beep", BOS_NO_ARG, 'b' }, { "color", BOS_NO_ARG, 'c' },
  { "no-color", BOS_NO_ARG, 'C' }, { "differences", BOS_OPT_ARG, 'd' },
  { "errexit", BOS_NO_ARG, 'e' }, { "chgexit", BOS_NO_ARG, 'g' },
  { "equexit", BOS_REQ_ARG, 'q' }, { "exec", BOS_NO_ARG, 'x' },
  { "help", BOS_NO_ARG, 'h' }, { "interval", BOS_REQ_ARG, 'n' },
  { "no-rerun", BOS_NO_ARG, 'r' }, { "no-title", BOS_NO_ARG, 't' },
  { "no-wrap", BOS_NO_ARG, 'w' }, { "precise", BOS_NO_ARG, 'p' },
  { "version", BOS_NO_ARG, 'v' }, { NULL, 0, 0 }
};

static void
bw_usage (FILE *to)
{
  fputs ("\nUsage:\n watch [options] command\n\nOptions:\n", to);
  for (char **line = watch_doc + 3; *line && **line; line++)
    fprintf (to, "%s\n", *line);
  fputs ("\n", to);
}

/* Seconds, with a fraction after '.' or ',' in every locale. Shorter
   intervals than a tenth of a second become one. */
static int
bw_parse_interval (const char *text, struct timespec *out)
{
  const char *p = text;
  int negative = 0, digits = 0;
  long long secs = 0;
  long nanos = 0, unit = 100000000L;

  while (isspace ((unsigned char) *p)) p++;
  if (*p == '-' || *p == '+') negative = *p++ == '-';
  for (; isdigit ((unsigned char) *p); p++, digits++)
    if (secs < INT_MAX) secs = secs * 10 + *p - '0';
  if (*p == '.' || *p == ',')
    for (p++; isdigit ((unsigned char) *p); p++, digits++, unit /= 10)
      nanos += unit * (*p - '0');
  if (digits == 0 || *p)
    {
      errno = EINVAL;
      return -1;
    }
  if (secs > INT_MAX) secs = INT_MAX;
  if (negative || (secs == 0 && nanos < 100000000L))
    {
      secs = 0;
      nanos = 100000000L;
    }
  out->tv_sec = (time_t) secs;
  out->tv_nsec = nanos;
  return 0;
}

static int
bw_parse_error (const char *text)
{
  builtin_error ("failed to parse argument: '%s': %s", text, strerror (EINVAL));
  return EXECUTION_FAILURE;
}

/* Read the options; the command is left in G's words. -1 to go on, or the
   status to return. */
static int
bw_parse_options (struct bw_options *o, bos_getopt *g)
{
  const char *env = getenv ("WATCH_INTERVAL");
  int c;

  o->interval.tv_sec = 2;
  o->equexit = -1;
  if (env && bw_parse_interval (env, &o->interval) < 0)
    {
      builtin_error ("Could not parse interval from WATCH_INTERVAL: '%s': %s", env, strerror (errno));
      return EXECUTION_FAILURE;
    }
  /* Options end at the first word of the command. */
  g->posix = 1;
  g->no_hint = 1;
  while ((c = bos_getopt_next (g)) != -1)
    switch (c)
      {
      case 'b': o->beep = 1; break;
      case 'c': o->no_color = 0; break;
      case 'C': o->no_color = 1; break;
      case 'd':
        o->diff = 1;
        if (g->optarg) o->permanent = 1;
        break;
      case 'e': o->errexit = 1; break;
      case 'g': o->chgexit = 1; break;
      case 'n':
        if (bw_parse_interval (g->optarg, &o->interval) < 0)
          return bw_parse_error (g->optarg);
        break;
      case 'p': o->precise = 1; break;
      case 'q':
        {
          char *end;
          errno = 0;
          long long n = strtoll (g->optarg, &end, 10);
          if (errno || end == g->optarg || *end)
            return bw_parse_error (g->optarg);
          o->equexit = n < 0 ? LLONG_MAX : n;
          break;
        }
      case 'r': o->no_rerun = 1; break;
      case 't': o->no_title = 1; break;
      case 'w': o->no_wrap = 1; break;
      case 'x': o->exec = 1; break;
      case 'h':
        bw_usage (stdout);
        return sh_chkwrite (EXECUTION_SUCCESS);
      case 'v':
        puts ("watch from procps-ng 4.0.4");
        return sh_chkwrite (EXECUTION_SUCCESS);
      default:
        bw_usage (stderr);
        return EXECUTION_FAILURE;
      }
  if (g->noperands == 0)
    {
      bw_usage (stderr);
      return EXECUTION_FAILURE;
    }
  return -1;
}

/* The words of the command with one space between them. */
static char *
bw_join (char **words)
{
  size_t total = 1;
  char *text, *end;
  for (char **w = words; *w; w++) total += strlen (*w) + 1;
  text = end = malloc (total);
  if (text == NULL)
    return NULL;
  for (char **w = words; *w; w++)
    {
      if (w != words) *end++ = ' ';
      end = stpcpy (end, *w);
    }
  return text;
}

/* Whether this process is watch itself: a job or a command script, not a
   shell that goes on after it. */
static int
bw_own_process (void)
{
  return subshell_environment != 0 || find_variable ("BASHOS_SHIM_COMMAND") != NULL;
}

int
watch_builtin (WORD_LIST *list)
{
  struct bw_state s;
  bos_getopt g;
  int rc;

  memset (&s, 0, sizeof s);
  bos_getopt_init (&g, "watch", "bcCd::eghn:pq:rtvwx", bw_longopts, list);
  rc = bw_parse_options (&s.opt, &g);
  s.argv = g.operands;
  s.term = stdout;
  s.tty = isatty (STDOUT_FILENO);
  if (rc < 0 && s.tty && !bw_open_terminal (&s))
    rc = EXECUTION_FAILURE;
  if (rc < 0)
    {
      s.command = bw_join (s.argv);
      if (s.command == NULL)
        {
          builtin_error ("%s", strerror (errno));
          rc = EXECUTION_FAILURE;
        }
    }
  if (rc < 0)
    {
      static const int signals[] = { SIGINT, SIGTERM, SIGHUP, SIGWINCH, SIGTSTP };
      enum { COUNT = sizeof signals / sizeof *signals };
      struct sigaction act, old[COUNT];

      bw_stop = bw_child = bw_resized = bw_suspended = 0;
      memset (&act, 0, sizeof act);
      /* No SA_RESTART: a signal ends the read or the wait it comes in. */
      sigemptyset (&act.sa_mask);
      for (int i = 0; i < COUNT; i++)
        {
          act.sa_handler = signals[i] == SIGWINCH ? bw_winch_handler
                           : signals[i] == SIGTSTP ? bw_tstp_handler : bw_stop_handler;
          sigaction (signals[i], NULL, &old[i]);
          /* An interactive shell ignores ^Z, and nohup has SIGHUP ignored. */
          if (old[i].sa_handler != SIG_IGN || signals[i] == SIGWINCH || signals[i] == SIGINT)
            sigaction (signals[i], &act, NULL);
        }
      bw_quiet_keys (&s);
      rc = bw_loop (&s);
      bw_leave_screen (&s);
      for (int i = 0; i < COUNT; i++)
        sigaction (signals[i], &old[i], NULL);
      /* A signal meant to end the shell that runs watch still does. */
      if ((bw_stop == SIGTERM || bw_stop == SIGHUP) && !bw_own_process ())
        kill (getpid (), bw_stop);
    }

  free ((char *) s.command);
  for (int i = 0; i < BW_CAPS; i++) free (s.cap[i]);
  bw_free_grid (&s.now);
  bw_free_grid (&s.before);
  bw_free_grid (&s.first);
  bw_free_grid (&s.shown);
  free (s.out.data);
  free (s.last_out.data);
  free (s.first_out.data);
  bos_getopt_free (&g);
  return rc;
}

/* bw_usage shows the lines from the first option to the empty one. */
char *watch_doc[] = {
  "Run a command again and again and show its output full screen.",
  "",
  "Options:",
  "  -b, --beep             ring the bell when the command fails",
  "  -c, --color            show the colors and styles the command asks for",
  "                           (this is the default)",
  "  -C, --no-color         show the escape sequences as text instead",
  "  -d, --differences[=permanent]",
  "                         highlight what changed since the last run, or",
  "                           with =permanent since the first one",
  "  -e, --errexit          when the command fails, wait for a key and exit",
  "  -g, --chgexit          exit when the output on the screen changes",
  "  -n, --interval SECS    time between two runs [2]; the fraction may",
  "                           follow a point or a comma",
  "  -p, --precise          count the interval from start to start",
  "  -q, --equexit RUNS     exit after RUNS runs without a change",
  "  -r, --no-rerun         do not run the command when the window changes",
  "  -t, --no-title         leave out the title and the blank row below it",
  "  -w, --no-wrap          cut long lines at the edge of the screen",
  "  -x, --exec             run the command itself, not through a shell",
  "  -h, --help             show this help and exit",
  "  -v, --version          show the version and exit",
  "",
  "The default interval can be set in WATCH_INTERVAL. Output that does not",
  "fit on the screen is not shown. Off a terminal the output of each run is",
  "passed on unchanged. Ctrl-C ends watch.",
  "",
  "Exit status: 0; 1 for a bad option; 8 after -e saw the command fail.",
  (char *) NULL
};

struct builtin watch_struct = {
  "watch",
  watch_builtin,
  BUILTIN_ENABLED,
  watch_doc,
  "watch [options] command [arg ...]",
  0
};
