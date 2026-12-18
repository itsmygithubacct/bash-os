/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int coreutils_builtin (WORD_LIST *);

int
groups_builtin (WORD_LIST *list)
{
  WORD_DESC verb = { .word = "groups" };
  WORD_LIST call = { .word = &verb, .next = list };
  return coreutils_builtin (&call);
}

char *groups_doc[] = {
  "List group memberships for named users or the current process.",
  "See help coreutils for the shared implementation.",
  (char *)0
};

struct builtin groups_struct = {
  "groups", groups_builtin, BUILTIN_ENABLED, groups_doc,
  "groups [USER...]", 0
};
