/* SPDX-License-Identifier: MIT */
/* numfmt.c — the numfmt(1) command as a bash loadable builtin.
 *
 *   numfmt [OPTION]... [NUMBER]...
 *
 * Shares common/numfmt-core.h with "coreutils numfmt". Either command
 * builds on its own. Written for bash-os from the coreutils manual and the
 * observed behaviour of GNU coreutils 9.7 numfmt.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include "loadables.h"
#include "numfmt-core.h"

int
numfmt_builtin (WORD_LIST *list)
{
  return bcu_numfmt_cmd (list);
}

char *numfmt_doc[] = {
  "Convert numbers to and from human-readable sizes.",
  "",
  "Read each NUMBER, or the numbers on standard input when there is none,",
  "and write it scaled, rounded, padded or formatted as the options say:",
  "--from and --to (none, auto, si, iec, iec-i), --round, --suffix,",
  "--padding, --format, --grouping, --field, --delimiter, --header and",
  "--invalid. See numfmt --help.",
  "",
  "Exit Status: 0 on success, 1 for a usage error, 2 when a number could",
  "not be converted.",
  (char *) NULL
};

struct builtin numfmt_struct = {
  "numfmt",
  numfmt_builtin,
  BUILTIN_ENABLED,
  numfmt_doc,
  "numfmt [OPTION]... [NUMBER]...",
  0
};
