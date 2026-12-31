/* SPDX-License-Identifier: MIT */
/* Shared by two independently selectable/loadable command names. */
#ifndef BASH_OS_CLEAR_IMPL_H
#define BASH_OS_CLEAR_IMPL_H

#include <config.h>
#include <stdio.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include "loadables.h"
#include "bashgetopt.h"

/* A deliberately finite table: no terminal database is needed in a static
   image. Keep the visible-screen and E3 capabilities separate for -x.
   VT100/VT102 carry a 50ms clear delay on terminal output. */
static const struct {
  const char *name;
  const char *screen;
  int scrollback;
} bashclear_terms[] = {
  { "xterm",                 "\033[H\033[2J", 1 },
  { "xterm-256color",        "\033[H\033[2J", 1 },
  { "xterm-color",           "\033[H\033[2J", 0 },
  { "xterm-kitty",           "\033[H\033[2J", 0 },
  { "alacritty",             "\033[H\033[2J", 1 },
  { "foot",                  "\033[H\033[2J", 1 },
  { "foot-direct",           "\033[H\033[2J", 1 },
  { "screen",                "\033[H\033[J",  0 },
  { "screen-256color",       "\033[H\033[J",  0 },
  { "screen.xterm-256color", "\033[H\033[2J", 0 },
  { "tmux",                  "\033[H\033[J",  1 },
  { "tmux-256color",         "\033[H\033[J",  1 },
  { "linux",                 "\033[H\033[J",  1 },
  { "vt100",                 "\033[H\033[J",  0 },
  { "vt102",                 "\033[H\033[J",  0 },
  { "vt220",                 "\033[H\033[J",  0 },
  { "ansi",                  "\033[H\033[J",  0 },
  { "rxvt",                  "\033[H\033[2J", 0 },
  { "rxvt-unicode",          "\033[H\033[2J", 0 },
  { "rxvt-unicode-256color", "\033[H\033[2J", 0 },
  { "st",                    "\033[H\033[2J", 0 },
  { "st-256color",           "\033[H\033[2J", 0 },
  { NULL, NULL, 0 }
};

/* Match the ncurses 50ms VT100 clear padding at the output speed.  A
   non-terminal output has no baud rate and therefore needs no padding. */
static void
bashclear_vt_padding (void)
{
  struct termios tio;
  unsigned long baud = 0, count;
  if (tcgetattr (STDOUT_FILENO, &tio) < 0)
    return;
  switch (cfgetospeed (&tio))
    {
    case B50: baud = 50; break;
    case B75: baud = 75; break;
    case B110: baud = 110; break;
    case B134: baud = 134; break;
    case B150: baud = 150; break;
    case B200: baud = 200; break;
    case B300: baud = 300; break;
    case B600: baud = 600; break;
    case B1200: baud = 1200; break;
    case B1800: baud = 1800; break;
    case B2400: baud = 2400; break;
    case B4800: baud = 4800; break;
    case B9600: baud = 9600; break;
    case B19200: baud = 19200; break;
    case B38400: baud = 38400; break;
#ifdef B57600
    case B57600: baud = 57600; break;
#endif
#ifdef B115200
    case B115200: baud = 115200; break;
#endif
#ifdef B230400
    case B230400: baud = 230400; break;
#endif
    default: break;
    }
  count = 50 * baud / 9000;
  while (count--)
    putchar (0);
}

static int
bashclear_version (void)
{
  puts ("clear (bash-os) " BASHOS_VERSION);
  return sh_chkwrite (EXECUTION_SUCCESS);
}

extern int bt_clear_compiled (const char *, int) __attribute__ ((weak));

/* ENV_ONLY: read TERM only when it is exported, as a separate clear process
   would see it. The unexported TERM=dumb that bash gives itself when the
   environment has none never counts. */
static int
bashclear_run_env (WORD_LIST *list, int env_only)
{
  SHELL_VAR *tv = find_variable ("TERM");
  const char *term = tv && (!env_only || exported_p (tv)) ? get_string_value ("TERM") : NULL;
  int opt, keep_scrollback = 0, i;

  if (term && !exported_p (tv) && !strcmp (term, "dumb"))
    term = NULL;

  if (list && !list->next && !strcmp (list->word->word, "--version"))
    return bashclear_version ();

  reset_internal_getopt ();
  while ((opt = internal_getopt (list, "T:Vx")) != -1)
    {
      switch (opt)
        {
        case 'T': term = list_optarg; break;
        case 'V': return bashclear_version ();
        case 'x': keep_scrollback = 1; break;
        case GETOPT_HELP:
          builtin_help ();
          return sh_chkwrite (EXECUTION_SUCCESS);
        default:
          builtin_usage ();
          return EXECUTION_FAILURE;
        }
    }
  if (loptend)
    {
      builtin_usage ();
      return EXECUTION_FAILURE;
    }

  /* ncurses clear's own wording, without a command-name prefix. */
  if (!term)
    {
      fflush (stdout);
      fputs ("TERM environment variable not set.\n", stderr);
      fflush (stderr);
      return EXECUTION_FAILURE;
    }
  if (bt_clear_compiled)
    {
      int rc = bt_clear_compiled (term, keep_scrollback);
      if (rc >= 0) return sh_chkwrite (rc ? EXECUTION_FAILURE : EXECUTION_SUCCESS);
    }
  if (!strcmp (term, "dumb"))
    return EXECUTION_FAILURE;
  for (i = 0; bashclear_terms[i].name; i++)
    if (!strcmp (term, bashclear_terms[i].name))
      {
        fputs (bashclear_terms[i].screen, stdout);
        if (!strcmp (term, "vt100") || !strcmp (term, "vt102"))
          bashclear_vt_padding ();
        if (bashclear_terms[i].scrollback && !keep_scrollback)
          fputs ("\033[3J", stdout);
        /* Flush now, report redirection errors, and recover stdout for the
           next builtin using Bash's existing output-error handling. */
        return sh_chkwrite (EXECUTION_SUCCESS);
      }
  fflush (stdout);
  fprintf (stderr, "'%s': unknown terminal type.\n", term);
  fflush (stderr);
  return EXECUTION_FAILURE;
}

static int
bashclear_run (WORD_LIST *list)
{
  return bashclear_run_env (list, 0);
}

#define BASHCLEAR_BUILTIN(fn) \
  int fn##_builtin (WORD_LIST *list) { return bashclear_run (list); } \
  char *fn##_doc[] = { \
    "Clear the terminal screen and, where supported, its scrollback.", \
    "", \
    #fn " [-x] [-T TERM] | -V | --version | --help", \
    "-T TERM overrides the shell's TERM variable; -x keeps scrollback.", \
    "-V/--version reports bashclear's version, not an ncurses version.", \
    "Writes control bytes to stdout, including when redirected; no newline.", \
    "", \
    "With tput built in, clear uses compiled terminfo entries and their E3 capability.", \
    "Fallback terminal names for systems without a compiled entry:", \
    "  xterm, xterm-256color, xterm-color, xterm-kitty, alacritty, foot,", \
    "  foot-direct, screen, screen-256color, screen.xterm-256color, tmux,", \
    "  tmux-256color, linux, vt100, vt102, vt220, ansi, rxvt, rxvt-unicode,", \
    "  rxvt-unicode-256color, st, st-256color.", \
    "Fallback scrollback clearing: xterm, xterm-256color, alacritty, foot, foot-direct,", \
    "tmux, tmux-256color and linux. Other names clear only the visible screen.", \
    "", \
    "Exit status: 0 on success; 1 for output errors, unset/unsupported TERM", \
    "or dumb (no output), and invalid options or operands.", \
    "clear and bashclear implement the same command and work independently.", \
    (char *)NULL \
  }; \
  struct builtin fn##_struct = { \
    #fn, fn##_builtin, BUILTIN_ENABLED, fn##_doc, \
    #fn " [-x] [-T TERM] | -V | --version | --help", 0 \
  };

#endif
