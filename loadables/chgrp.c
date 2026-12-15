/* SPDX-License-Identifier: MIT */
/* chgrp: change the group of files. A bash-os loadable written from the
   coreutils manual, POSIX chgrp and the observed behaviour of GNU
   coreutils 9.7; the work is shared with chown in chown-operand.h. */
#include <config.h>
#include "loadables.h"
#include "chown-operand.h"

int
chgrp_builtin (WORD_LIST *list)
{
  return bos_chown_main (list, 1);
}

char *chgrp_doc[] = {
  "Change file group.",
  "",
  "chgrp [OPTION]... GROUP FILE...   GROUP is a name or a number.",
  "chgrp [OPTION]... --reference=RFILE FILE...",
  "",
  "Give each FILE the group GROUP, or with --reference RFILE's group.",
  "A leading '+' takes GROUP as a number.",
  "",
  "  -c, --changes          print a line only for files that changed",
  "  -f, --silent, --quiet  leave out most error messages",
  "  -v, --verbose          print a line for every file",
  "      --dereference      change what a symbolic link points to (the",
  "                         default), not the link",
  "  -h, --no-dereference   change symbolic links themselves",
  "      --from=CURRENT_OWNER:CURRENT_GROUP",
  "                         change a file only when its owner and group are",
  "                         these",
  "      --no-preserve-root  allow -R on '/' (the default)",
  "      --preserve-root    refuse -R on '/'",
  "      --reference=RFILE  take the group from RFILE; a symbolic link",
  "                         RFILE is always followed",
  "  -R, --recursive        descend into directories",
  "",
  "With -R: -H follows an argument that is a symbolic link to a directory,",
  "-L follows every symbolic link to a directory, -P (the default) none.",
  (char *) NULL
};

struct builtin chgrp_struct = {
  "chgrp", chgrp_builtin, BUILTIN_ENABLED, chgrp_doc,
  "chgrp GROUP FILE...", 0
};
