/* SPDX-License-Identifier: MIT */
/* captoinfo: print termcap entries as terminfo (tic.c). */
#include <config.h>
#include "loadables.h"
#include "terminfo-entry.h"

int
captoinfo_builtin (WORD_LIST *list)
{
  return bashos_tic (list, "captoinfo", 'I');
}

char *captoinfo_doc[] = {
  "Print termcap entries as terminfo.",
  "",
  "Read FILE and print its entries in the form of terminfo, as tic -I does.",
  "Without FILE, print the entry of the terminal in TERM from the file in",
  "TERMCAP or from /etc/termcap. The options are those of tic.",
  "",
  "Exit Status:",
  "Returns success unless FILE cannot be read or understood.",
  (char *) NULL
};

struct builtin captoinfo_struct = {
  "captoinfo", captoinfo_builtin, BUILTIN_ENABLED, captoinfo_doc,
  "captoinfo [-1afLNqrtTUVWx] [-e NAMES] [-w[N]] [FILE]", 0
};
