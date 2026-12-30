/* SPDX-License-Identifier: MIT */
/* scp — copy files between hosts, as the scp of Debian 13 does. The command is
   in common/scp-client.h. The older way of sftp.c is used only when it is
   asked for. */
#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "loadables.h"
#include "command-run.h"
#include "scp-client.h"

extern int bashsftp_scp_dispatch (WORD_LIST *list);
extern int bashsftp_private_wanted (WORD_LIST *list, int variable);

int
scp_builtin (WORD_LIST *list)
{
  int remote = 0;
  for (WORD_LIST *l = list; l; l = l->next)
    remote |= *l->word->word != '-' && sf_colon (l->word->word);
  /* A user without an entry in /etc/passwd gets to no host, however
     BASHSSH_TRANSPORT is set: the usual way says so as OpenSSH does. */
  int variable = remote && getenv ("BASHSSH_TRANSPORT") && getpwuid (getuid ());
  int older = remote ? bashsftp_private_wanted (list, variable) : 0;
  if (older < 0)
    return EXECUTION_FAILURE;
  if (!older)
    return bos_run_apart (list, sn_main);
  int rc = bashsftp_scp_dispatch (list);
  return rc == EX_USAGE ? EXECUTION_FAILURE : rc;
}

char *scp_doc[] = {
  "Copy files between hosts.",
  "",
  "SOURCE and TARGET are files of this host, [user@]host:[path], or",
  "scp://[user@]host[:port][/path]. ssh makes the connection, and SFTP moves",
  "the files. A path that does not start with a slash is below the home folder",
  "there. A name of this host that has a colon needs a slash before it: ./a:b.",
  "With more than one SOURCE, TARGET has to be a folder.",
  "",
  "  -r  copy folders with everything in them       -p  keep times and modes",
  "  -3  copy between two other hosts through this one, which is the default",
  "  -R  let the first of two other hosts copy to the second",
  "  -O  use the older protocol, for hosts without an SFTP server",
  "  -T  do not check that the names from -O are those asked for",
  "  -l N  use at most N Kbit/s                     -B  never ask for a password",
  "  -P PORT  the port of ssh there                 -S PROGRAM  use it in place of ssh",
  "  -D FILE  talk to this SFTP server of this host  -X nrequests=N, -X buffer=SIZE",
  "  -q -v  say less, or more                       -4 -6 -A -C -c -F -i -J -o  are given to ssh",
  "",
  "The exit status is 0, 1 when a file was not copied, or 255 when there is no",
  "connection.",
  "",
  "With --openssh, or with BASHSSH_TRANSPORT=openssh, each step is a command of the",
  "shell there, run over ssh: scp --openssh [-r] [-P PORT] [-i KEY] [-l USER] SRC DST",
  (char *) NULL
};

struct builtin scp_struct = {
  "scp",
  scp_builtin,
  BUILTIN_ENABLED,
  scp_doc,
  "scp [-346ABCOpqRrsTv] [-c cipher] [-D server] [-F config] [-i key] [-J host] [-l limit] [-o option] [-P port] [-S program] [-X option] source ... target",
  0
};
