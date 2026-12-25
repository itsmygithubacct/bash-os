/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int coreutils_builtin (WORD_LIST *);

int
factor_builtin (WORD_LIST *list)
{
  WORD_DESC verb = { .word = "factor" };
  WORD_LIST call = { .word = &verb, .next = list };
  return coreutils_builtin (&call);
}

char *factor_doc[] = {
  "Print the prime factors of each NUMBER.",
  "",
  "Without a NUMBER, the numbers are read from standard input, separated by",
  "blanks or line ends. They can be of any size.",
  "",
  "  -h, --exponents  write a repeated factor once, as p^e",
  "",
  "Exit status: 0, or 1 when something was not a number.",
  (char *)0
};

struct builtin factor_struct = {
  "factor", factor_builtin, BUILTIN_ENABLED, factor_doc,
  "factor [OPTION] [NUMBER]...", 0
};
