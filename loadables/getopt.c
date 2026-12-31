/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "finish-output.h"

extern int bashos_opt_run (WORD_LIST *);

int
getopt_builtin (WORD_LIST *list)
{
  int rc = bashos_opt_run (list);
  return bos_finish_output (0) ? 3 : rc;
}

char *getopt_doc[] = {
  "Parse options and quote the resulting arguments for a shell.",
  "Use -o for short options and -l for comma-separated long options.",
  "A colon requires an argument and two colons allow an optional one.",
  "See help opt for the full list of supported options.",
  (char *)0
};

struct builtin getopt_struct = {
  "getopt", getopt_builtin, BUILTIN_ENABLED, getopt_doc,
  "getopt [OPTIONS] [--] [OPTSTRING] [ARG ...]", 0
};
