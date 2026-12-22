/* SPDX-License-Identifier: MIT */
/* sftp-server - the server side of SFTP, as the program of that name in
   Debian 13 does it. sshd uses the same code as internal-sftp. The build and
   config/build-packages.py write the table entry, whose name in C would need a
   hyphen. */
#include <config.h>

#include <errno.h>
#include <unistd.h>

#include "loadables.h"
#include "command-run.h"
#include "run-apart.h"
#include "sftp-server.h"

int
sftp_server_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, sv_main);
}

char *sftp_server_doc[] = {
    "Answer the requests of an SFTP client.",
    "",
    "Requests come from standard input and the answers go to standard output.",
    "sshd starts this for the subsystem sftp; it is of no use by hand, except",
    "with `sftp -D'. It does what the user that runs it may do.",
    "",
    "Options:",
    "  -d FOLDER      start in FOLDER; %d is the home folder, %u the user",
    "  -e             write the log to standard error, not to the system log",
    "  -f FACILITY    log as FACILITY, such as LOCAL3 (default AUTH)",
    "  -l LEVEL       what to log: QUIET, FATAL, ERROR (the default), INFO,",
    "                 VERBOSE, or DEBUG1 to DEBUG3",
    "  -P REQUESTS    refuse these requests, separated by commas",
    "  -p REQUESTS    refuse all requests but these",
    "  -Q requests    list the names of the requests",
    "  -R             refuse everything that changes something",
    "  -u UMASK       use this mask for new files, in octal",
    "",
    "Exit Status:",
    "0 when the client has ended the session, more after an error.",
    (char *) NULL
};
