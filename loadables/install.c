/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int coreutils_builtin (WORD_LIST *);

int
install_builtin (WORD_LIST *list)
{
  WORD_DESC verb = { .word = "install" };
  WORD_LIST call = { .word = &verb, .next = list };
  return coreutils_builtin (&call);
}

char *install_doc[] = {
  "Copy files or create directories with selected modes.",
  "See help coreutils for the shared implementation.",
  (char *)0
};

struct builtin install_struct = {
  "install", install_builtin, BUILTIN_ENABLED, install_doc,
  "install [OPTION]... SOURCE... DEST", 0
};
