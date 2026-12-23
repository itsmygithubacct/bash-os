/* SPDX-License-Identifier: MIT */
/* infotocap: print terminfo entries as termcap (tic.c). */
#include <config.h>
#include "loadables.h"
#include "terminfo-entry.h"

int
infotocap_builtin (WORD_LIST *list)
{
  return bashos_tic (list, "infotocap", 'C');
}

char *infotocap_doc[] = {
  "Print terminfo entries as termcap.",
  "",
  "Read FILE and print its entries in the form of termcap, as tic -C does.",
  "The options are those of tic.",
  "",
  "Exit Status:",
  "Returns success unless FILE cannot be read or understood.",
  (char *) NULL
};

struct builtin infotocap_struct = {
  "infotocap", infotocap_builtin, BUILTIN_ENABLED, infotocap_doc,
  "infotocap [-1aKfNqrtTUVWx] [-e NAMES] [-w[N]] FILE", 0
};
