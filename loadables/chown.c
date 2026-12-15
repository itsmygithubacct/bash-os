/* SPDX-License-Identifier: MIT */
/* chown: change the owner and group of files. A bash-os loadable written
   from the coreutils manual, POSIX chown and the observed behaviour of GNU
   coreutils 9.7; the work is shared with chgrp in chown-operand.h. */
#include <config.h>
#include "loadables.h"
#include "chown-operand.h"

int
chown_builtin (WORD_LIST *list)
{
  return bos_chown_main (list, 0);
}

char *chown_doc[] = {
  "Change file owner and group.",
  "",
  "chown [OPTION]... [OWNER][:[GROUP]] FILE...",
  "chown [OPTION]... --reference=RFILE FILE...",
  "",
  "Give each FILE the owner OWNER, the group GROUP, or both, or with",
  "--reference the owner and group of RFILE.",
  "",
  "  -c, --changes          print a line only for files that changed",
  "  -f, --silent, --quiet  leave out most error messages",
  "  -v, --verbose          print a line for every file",
  "      --dereference      change what a symbolic link points to (the",
  "                         default), not the link",
  "  -h, --no-dereference   change symbolic links themselves",
  "      --from=CURRENT_OWNER:CURRENT_GROUP",
  "                         change a file only when its owner and group are",
  "                         these; a part left empty matches anything",
  "      --no-preserve-root  allow -R on '/' (the default)",
  "      --preserve-root    refuse -R on '/'",
  "      --reference=RFILE  take owner and group from RFILE; a symbolic",
  "                         link RFILE is always followed",
  "  -R, --recursive        descend into directories",
  "",
  "With -R: -H follows an argument that is a symbolic link to a directory,",
  "-L follows every symbolic link to a directory, -P (the default) none.",
  "",
  "An OWNER left out is not changed, nor is a GROUP left out; but OWNER: with",
  "a name and nothing after the colon sets the group to that user's login",
  "group. Either may be a number; a leading '+' always takes it as a number.",
  (char *) NULL
};

struct builtin chown_struct = {
  "chown", chown_builtin, BUILTIN_ENABLED, chown_doc,
  "chown OWNER[:GROUP] FILE...", 0
};
