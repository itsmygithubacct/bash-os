/* SPDX-License-Identifier: MIT */
/* stty.c — the stty command.
 *
 * The settings themselves live in bashtermraw.c (btr_stty). This file is
 * the command people type: help, version, and then that implementation.
 * A profile that includes stty also has to include bashtermraw.
 */

#include <config.h>
#include <stdio.h>
#include <string.h>

#include "loadables.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"

extern char *dist_version;
extern int btr_stty (WORD_LIST *);

int
stty_builtin (WORD_LIST *list)
{
  WORD_LIST *p;

  for (p = list; p; p = p->next)
    {
      const char *w = p->word->word;

      if (strcmp (w, "--") == 0)
        break;
      if (strcmp (w, "--help") == 0)
        {
          if (!bos_gnu_help ("stty"))
            {
              puts ("Usage: stty [-F DEVICE] [-a|-g] [SETTING]...");
              puts ("Show or change the terminal settings on standard input.");
            }
          return EXECUTION_SUCCESS;
        }
      if (strcmp (w, "--version") == 0)
        {
          printf ("stty (bash-os) %s\n", dist_version ? dist_version : "");
          return EXECUTION_SUCCESS;
        }
      if (strncmp (w, "--help=", 7) == 0 || strncmp (w, "--version=", 10) == 0)
        {
          bos_shim_bad_option (w, 0, "stty");
          return EXECUTION_FAILURE;
        }
    }
  return btr_stty (list) == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
}

char *stty_doc[] = {
  "Show or change terminal line settings.",
  "",
  "With no SETTING, print the settings of standard input in a short form.",
  "-a prints every setting. -g prints one line that stty can read back.",
  "-F DEVICE, or --file=DEVICE, uses that device instead of standard input.",
  "A SETTING names a flag (raw, sane, -echo), a speed, rows or columns,",
  "or a control character such as erase.",
  "Standard input must be a terminal, unless -F names one.",
  (char *) NULL
};

struct builtin stty_struct = {
  "stty",
  stty_builtin,
  BUILTIN_ENABLED,
  stty_doc,
  "stty [-F DEVICE] [-a|-g] [SETTING...]",
  0
};
